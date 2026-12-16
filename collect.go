package main

import (
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// psout runs a PowerShell one-liner and returns its trimmed stdout (Windows metric collection).
func psout(cmd string) string {
	return run("powershell", "-NoProfile", "-NonInteractive", "-Command", cmd)
}
func psfloat(cmd string) float64 {
	v, _ := strconv.ParseFloat(strings.TrimSpace(psout(cmd)), 64)
	return v
}

// MetricsSnapshot mirrors the spec's data model (schema 1).
type MetricsSnapshot struct {
	Schema    int       `json:"schema"`
	Name      string    `json:"name"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	UptimeSec int       `json:"uptimeSec"`
	CPUPct    *float64  `json:"cpuPct"`
	Load      []float64 `json:"load"`
	Mem       Bytes2    `json:"mem"`
	Disks     []Disk    `json:"disks"`
	Net       Net       `json:"net"`
	Services  []Service `json:"services"`
	Firewall  Firewall  `json:"firewall"`
	IPS       IPS       `json:"ips"`
	GPUs      []GPU     `json:"gpus,omitempty"`
}

// GPU is one accelerator's telemetry (NVIDIA via nvidia-smi, AMD via rocm-smi). The fields that
// matter for a GPU farm / mining rig: thermals, utilization, power, fan, VRAM.
type GPU struct {
	Index      int     `json:"index"`
	Vendor     string  `json:"vendor"` // nvidia | amd
	Name       string  `json:"name"`
	TempC      float64 `json:"tempC"`
	UtilPct    float64 `json:"utilPct"`
	MemUsedMB  float64 `json:"memUsedMB"`
	MemTotalMB float64 `json:"memTotalMB"`
	PowerW     float64 `json:"powerW"`
	FanPct     float64 `json:"fanPct"`
}

type Bytes2 struct {
	UsedBytes  float64 `json:"usedBytes"`
	TotalBytes float64 `json:"totalBytes"`
}
type Disk struct {
	Mount      string  `json:"mount"`
	UsedBytes  float64 `json:"usedBytes"`
	TotalBytes float64 `json:"totalBytes"`
}
type Iface struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
}
type Net struct {
	UpInterfaces int     `json:"upInterfaces"`
	Interfaces   []Iface `json:"interfaces"`
}
type Service struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
}
type Firewall struct {
	UFWActive *bool `json:"ufwActive"`
}
type IPS struct {
	Fail2banRunning bool `json:"fail2banRunning"`
	BansLastHour    int  `json:"bansLastHour"`
}

func collectMetrics() MetricsSnapshot {
	m := MetricsSnapshot{Schema: 1, Name: cfg.Name, OS: osPretty(), Arch: runtimeArch(), UptimeSec: int(uptimeSeconds())}
	m.CPUPct = cpuPercent()
	m.Load = loadAvg()
	m.Mem = memInfo()
	m.Disks = diskInfo()
	m.Net = netInfo()
	m.Services = detectServices()
	m.Firewall = firewallInfo()
	m.IPS = ipsInfo()
	m.GPUs = collectGPU()
	return m
}

// collectGPU returns per-GPU telemetry when an NVIDIA or AMD toolchain is present (nil otherwise, so
// non-GPU hosts pay nothing). NVIDIA is exact; AMD is best-effort over rocm-smi's CSV.
func collectGPU() []GPU {
	if hasCmd("nvidia-smi") {
		if g := collectNvidia(); len(g) > 0 {
			return g
		}
	}
	if hasCmd("rocm-smi") {
		return collectROCm()
	}
	return nil
}

func collectNvidia() []GPU {
	out := run("nvidia-smi",
		"--query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,fan.speed",
		"--format=csv,noheader,nounits")
	var gpus []GPU
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, ",")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		if len(f) < 8 {
			continue
		}
		gpus = append(gpus, GPU{
			Index: atoiSafe(f[0]), Vendor: "nvidia", Name: f[1],
			TempC: pf(f[2]), UtilPct: pf(f[3]), MemUsedMB: pf(f[4]), MemTotalMB: pf(f[5]),
			PowerW: pf(f[6]), FanPct: pf(f[7]),
		})
	}
	return gpus
}

// collectROCm parses `rocm-smi --csv` generically: it finds columns by keyword since headers vary by
// ROCm version. Missing fields stay zero.
func collectROCm() []GPU {
	out := run("rocm-smi", "--showtemp", "--showuse", "--showpower", "--showmeminfo", "vram", "--csv")
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		return nil
	}
	header := strings.Split(lines[0], ",")
	col := func(keys ...string) int {
		for i, h := range header {
			hl := strings.ToLower(h)
			for _, k := range keys {
				if strings.Contains(hl, k) {
					return i
				}
			}
		}
		return -1
	}
	tC, uC := col("temperature", "edge", "junction"), col("gpu use", "gpu_use", "use (%)")
	pC := col("average graphics package power", "power")
	usedC, totC := col("vram total used", "used memory"), col("vram total memory", "total memory")
	at := func(f []string, i int) float64 {
		if i < 0 || i >= len(f) {
			return 0
		}
		return pf(f[i])
	}
	var gpus []GPU
	for idx, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, ",")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		// rocm-smi reports VRAM in bytes; normalize to MB.
		used, tot := at(f, usedC), at(f, totC)
		if used > 1<<20 {
			used /= 1 << 20
		}
		if tot > 1<<20 {
			tot /= 1 << 20
		}
		gpus = append(gpus, GPU{Index: idx, Vendor: "amd", Name: "AMD GPU " + itoa(idx),
			TempC: at(f, tC), UtilPct: at(f, uC), PowerW: at(f, pC), MemUsedMB: used, MemTotalMB: tot})
	}
	return gpus
}

func pf(s string) float64   { v, _ := strconv.ParseFloat(strings.TrimSpace(s), 64); return v }
func atoiSafe(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

func runtimeArch() string { return runtime.GOARCH }

func osPretty() string {
	if runtime.GOOS == "windows" {
		if c := psout(`(Get-CimInstance Win32_OperatingSystem).Caption`); c != "" {
			return strings.TrimSpace(c + " " + psout(`(Get-CimInstance Win32_OperatingSystem).Version`))
		}
		return "Windows"
	}
	if runtime.GOOS == "darwin" {
		name := run("sw_vers", "-productName")
		ver := run("sw_vers", "-productVersion")
		if name != "" {
			return strings.TrimSpace(name + " " + ver)
		}
	}
	if b, err := readFileBounded("/etc/os-release", 1<<20); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	return run("uname", "-sr")
}

func uptimeSeconds() float64 {
	if runtime.GOOS == "windows" {
		return psfloat(`[int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds`)
	}
	if b, err := readFileBounded("/proc/uptime", 1<<20); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				return v
			}
		}
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		// kern.boottime: "{ sec = 1700000000, usec = 0 } ..." (same format on macOS + FreeBSD)
		bt := run("sysctl", "-n", "kern.boottime")
		if i := strings.Index(bt, "sec ="); i >= 0 {
			rest := bt[i+5:]
			rest = strings.TrimLeft(rest, " ")
			if c := strings.IndexAny(rest, ", }"); c > 0 {
				if sec, err := strconv.ParseFloat(strings.TrimSpace(rest[:c]), 64); err == nil {
					return float64(time.Now().Unix()) - sec
				}
			}
		}
	}
	return 0
}

// cpuPercent samples /proc/stat twice ~200ms apart for a busy% reading (Linux), or parses `top` on macOS.
func cpuPercent() *float64 {
	if runtime.GOOS == "windows" {
		s := strings.TrimSpace(psout(`(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average`))
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			return &v
		}
		return nil
	}
	if runtime.GOOS == "darwin" {
		out := run("top", "-l", "1", "-n", "0")
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "CPU usage") {
				for _, part := range strings.Split(l, ",") {
					if strings.Contains(part, "idle") {
						f := strings.Fields(strings.ReplaceAll(part, "%", " "))
						if len(f) > 0 {
							if val, err := strconv.ParseFloat(f[0], 64); err == nil {
								busy := 100 - val
								return &busy
							}
						}
					}
				}
			}
		}
		return nil
	}
	if runtime.GOOS == "freebsd" {
		// kern.cp_time is cumulative "user nice sys intr idle" ticks; sample twice for a busy%.
		read := func() (idle, total float64, ok bool) {
			f := strings.Fields(run("sysctl", "-n", "kern.cp_time"))
			if len(f) < 5 {
				return 0, 0, false
			}
			var sum float64
			for i, s := range f {
				v, _ := strconv.ParseFloat(s, 64)
				sum += v
				if i == 4 {
					idle = v
				}
			}
			return idle, sum, true
		}
		i1, t1, ok1 := read()
		if !ok1 {
			return nil
		}
		sleepMs(200)
		i2, t2, ok2 := read()
		if !ok2 || t2 == t1 {
			return nil
		}
		pct := (1 - (i2-i1)/(t2-t1)) * 100
		if pct < 0 {
			pct = 0
		}
		return &pct
	}
	read := func() (idle, total float64, ok bool) {
		b, err := readFileBounded("/proc/stat", 1<<20)
		if err != nil {
			return 0, 0, false
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "cpu ") {
				f := strings.Fields(l)[1:]
				var sum float64
				for i, s := range f {
					v, _ := strconv.ParseFloat(s, 64)
					sum += v
					if i == 3 { // idle
						idle = v
					}
				}
				return idle, sum, true
			}
		}
		return 0, 0, false
	}
	i1, t1, ok1 := read()
	if !ok1 {
		return nil
	}
	sleepMs(200)
	i2, t2, ok2 := read()
	if !ok2 || t2 == t1 {
		return nil
	}
	pct := (1 - (i2-i1)/(t2-t1)) * 100
	if pct < 0 {
		pct = 0
	}
	return &pct
}

func loadAvg() []float64 {
	if b, err := readFileBounded("/proc/loadavg", 1<<20); err == nil {
		f := strings.Fields(string(b))
		var out []float64
		for i := 0; i < 3 && i < len(f); i++ {
			if v, err := strconv.ParseFloat(f[i], 64); err == nil {
				out = append(out, v)
			}
		}
		return out
	}
	return nil
}

func memInfo() Bytes2 {
	if runtime.GOOS == "windows" {
		free := psfloat(`(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory`)      // KB
		total := psfloat(`(Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize`) // KB
		if total > 0 {
			used := (total - free) * 1024
			if used < 0 {
				used = 0
			}
			return Bytes2{UsedBytes: used, TotalBytes: total * 1024}
		}
		return Bytes2{}
	}
	if runtime.GOOS == "darwin" {
		total, _ := strconv.ParseFloat(run("sysctl", "-n", "hw.memsize"), 64)
		// Used ≈ total − (free + inactive) pages × pagesize.
		psz, _ := strconv.ParseFloat(run("sysctl", "-n", "hw.pagesize"), 64)
		var freePages float64
		for _, l := range strings.Split(run("vm_stat"), "\n") {
			ll := strings.ToLower(l)
			if strings.Contains(ll, "pages free") || strings.Contains(ll, "pages inactive") {
				digits := strings.TrimFunc(strings.TrimSpace(strings.SplitN(l, ":", 2)[len(strings.SplitN(l, ":", 2))-1]), func(r rune) bool { return r < '0' || r > '9' })
				if v, err := strconv.ParseFloat(digits, 64); err == nil {
					freePages += v
				}
			}
		}
		if total > 0 && psz > 0 {
			used := total - freePages*psz
			if used < 0 {
				used = 0
			}
			return Bytes2{UsedBytes: used, TotalBytes: total}
		}
		return Bytes2{}
	}
	if runtime.GOOS == "freebsd" {
		psz := pf(run("sysctl", "-n", "hw.pagesize"))
		total := pf(run("sysctl", "-n", "hw.physmem"))
		free := pf(run("sysctl", "-n", "vm.stats.vm.v_free_count"))
		inact := pf(run("sysctl", "-n", "vm.stats.vm.v_inactive_count"))
		cache := pf(run("sysctl", "-n", "vm.stats.vm.v_cache_count"))
		if total > 0 && psz > 0 {
			used := total - (free+inact+cache)*psz
			if used < 0 {
				used = 0
			}
			return Bytes2{UsedBytes: used, TotalBytes: total}
		}
		return Bytes2{}
	}
	b, err := readFileBounded("/proc/meminfo", 1<<20)
	if err != nil {
		return Bytes2{}
	}
	var total, avail float64
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseFloat(f[1], 64)
		switch f[0] {
		case "MemTotal:":
			total = kb * 1024
		case "MemAvailable:":
			avail = kb * 1024
		}
	}
	return Bytes2{UsedBytes: total - avail, TotalBytes: total}
}

func diskInfo() []Disk {
	if runtime.GOOS == "windows" {
		var disks []Disk
		out := psout(`Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { "$($_.DeviceID) $($_.Size) $($_.FreeSpace)" }`)
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(strings.TrimSpace(l))
			if len(f) < 3 {
				continue
			}
			size, _ := strconv.ParseFloat(f[1], 64)
			free, _ := strconv.ParseFloat(f[2], 64)
			if size > 0 {
				disks = append(disks, Disk{Mount: f[0], UsedBytes: size - free, TotalBytes: size})
			}
		}
		return disks
	}
	// `df -kP` is portable; report each real (non-tmpfs) mount.
	out := run("df", "-kP")
	var disks []Disk
	for i, l := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		fs := f[0]
		if strings.HasPrefix(fs, "tmpfs") || strings.HasPrefix(fs, "devtmpfs") || fs == "overlay" || fs == "devfs" || fs == "procfs" || fs == "linprocfs" {
			continue
		}
		used, _ := strconv.ParseFloat(f[2], 64)
		total, _ := strconv.ParseFloat(f[1], 64)
		disks = append(disks, Disk{Mount: f[5], UsedBytes: used * 1024, TotalBytes: total * 1024})
	}
	return disks
}

func netInfo() Net {
	var n Net
	if runtime.GOOS == "windows" {
		// net.Interfaces is cross-platform; count non-loopback interfaces that are up.
		ifaces, _ := net.Interfaces()
		for _, in := range ifaces {
			if in.Flags&net.FlagLoopback != 0 {
				continue
			}
			up := in.Flags&net.FlagUp != 0
			n.Interfaces = append(n.Interfaces, Iface{Name: in.Name, Up: up})
			if up {
				n.UpInterfaces++
			}
		}
		return n
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		// Count interfaces reporting "status: active" (excluding loopback) — ifconfig on macOS + FreeBSD.
		var iface string
		for _, l := range strings.Split(run("ifconfig"), "\n") {
			if len(l) > 0 && l[0] != ' ' && l[0] != '\t' {
				iface = strings.TrimSuffix(strings.Fields(l)[0], ":")
			}
			if strings.Contains(l, "status: active") && iface != "" && !strings.HasPrefix(iface, "lo") {
				n.Interfaces = append(n.Interfaces, Iface{Name: iface, Up: true})
				n.UpInterfaces++
			}
		}
		return n
	}
	out := run("ip", "-br", "link")
	if out != "" {
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) < 2 || f[0] == "lo" {
				continue
			}
			up := strings.EqualFold(f[1], "UP")
			n.Interfaces = append(n.Interfaces, Iface{Name: f[0], Up: up})
			if up {
				n.UpInterfaces++
			}
		}
	}
	return n
}

func detectServices() []Service {
	if runtime.GOOS == "windows" {
		var out []Service
		running := map[string]bool{}
		for _, l := range strings.Split(psout(`Get-Service | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name }`), "\n") {
			running[strings.ToLower(strings.TrimSpace(l))] = true
		}
		// Map common Windows service names to the same labels the app shows for other OSes.
		for svcName, label := range map[string]string{
			"w3svc": "iis", "nginx": "nginx", "mysql": "mysql", "mysql80": "mysql",
			"postgresql": "postgres", "mssqlserver": "mssql",
			"docker": "docker", "com.docker.service": "docker", "sshd": "sshd",
			"dns": "named", "redis": "redis",
		} {
			if running[svcName] {
				out = append(out, Service{Name: label, Running: true})
			}
		}
		return out
	}
	procs := []string{"httpd", "apache2", "nginx", "caddy", "mysqld", "postgres",
		"php-fpm", "dockerd", "redis-server", "memcached", "mongod", "sshd", "named"}
	var out []Service
	for _, p := range procs {
		if pgrep(p) {
			out = append(out, Service{Name: p, Running: true})
		}
	}
	return out
}

func firewallInfo() Firewall {
	var f Firewall
	if hasCmd("ufw") {
		s := run("ufw", "status")
		if s == "" {
			s = grepFile("/etc/ufw/ufw.conf", "ENABLED")
		}
		ls := strings.ToLower(s)
		var active bool
		if strings.Contains(ls, "inactive") || strings.Contains(ls, "=no") {
			active = false
		} else if strings.Contains(ls, "active") || strings.Contains(ls, "=yes") {
			active = true
		} else {
			return f
		}
		f.UFWActive = &active
	}
	return f
}

func ipsInfo() IPS {
	var i IPS
	if hasCmd("fail2ban-client") {
		i.Fail2banRunning = run("fail2ban-client", "ping") != "" || pgrep("fail2ban-server")
		i.BansLastHour = countBansLastHour()
	}
	return i
}

func countBansLastHour() int {
	for _, p := range []string{"/var/log/fail2ban.log", "/opt/homebrew/var/log/fail2ban.log"} {
		if content, err := tailVerifiedRegularFile(p, 2000); err == nil {
			return countRecentBans(content, time.Now())
		}
	}
	return 0
}

func countRecentBans(content string, now time.Time) int {
	since := now.Add(-time.Hour)
	count := 0
	for _, line := range strings.Split(content, "\n") {
		if !strings.Contains(line, " Ban ") || len(line) < 19 {
			continue
		}
		timestamp, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], time.Local)
		if err == nil && !timestamp.Before(since) && !timestamp.After(now) {
			count++
		}
	}
	return count
}

// --- small shell helpers ---

func run(name string, args ...string) string {
	return commandOutput(maxCommandOutputBytes, name, args...)
}

func pgrep(name string) bool {
	return commandSucceeds("pgrep", "-x", name)
}

func grepFile(path, sub string) string {
	b, err := readFileBounded(path, 1<<20)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return ""
}

func sleepMs(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }
