//go:build windows

package agent

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// vssSnapshot creates Volume Shadow Copy Service shadow copies via the
// Win32_ShadowCopy WMI class (works on both client and server Windows, unlike
// diskshadow.exe which ships only with Server). Each distinct volume gets a
// shadow; files are read through the shadow's GLOBALROOT device path so the
// backup is internally consistent and can capture open/locked files.
// Requires an elevated (Administrator) process.
type vssSnapshot struct {
	devices  map[string]string // "C:" -> `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`
	shadowID map[string]string // "C:" -> WMI shadow id (for teardown)
	logf     func(string, ...interface{})
}

// newSnapshot shadows the volumes of paths, which are the paths the backup
// will actually read (links already resolved by the caller, EBS-214).
func newSnapshot(useVSS bool, paths []string, logf func(string, ...interface{})) (snapshot, error) {
	if !useVSS {
		return passthrough{}, nil
	}

	vols := map[string]bool{}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		v := strings.ToUpper(filepath.VolumeName(abs))
		if v == "" {
			continue
		}
		// Only a drive letter reaches the PowerShell that creates the shadow:
		// a network share (which a link can point at) is refused here, so no
		// path text can ever be read as PowerShell.
		if !isDriveVolume(v) {
			return nil, fmt.Errorf("-snapshot works on local drives only; %s is read from %s", p, v)
		}
		vols[v] = true
	}
	if len(vols) == 0 {
		return passthrough{}, nil
	}

	vs := &vssSnapshot{devices: map[string]string{}, shadowID: map[string]string{}, logf: logf}
	for v := range vols {
		id, dev, err := createShadow(v)
		if err != nil {
			vs.cleanup()
			return nil, fmt.Errorf("create VSS shadow for %s (run as Administrator): %w", v, err)
		}
		vs.devices[v] = dev
		vs.shadowID[v] = id
		logf("VSS shadow for %s: %s", v, dev)
	}
	return vs, nil
}

func (v *vssSnapshot) mapPath(orig string) string {
	abs, err := filepath.Abs(orig)
	if err != nil {
		return orig
	}
	vol := strings.ToUpper(filepath.VolumeName(abs))
	dev, ok := v.devices[vol]
	if !ok {
		return orig
	}
	// abs[len(vol):] is the volume-relative path incl. its leading separator,
	// e.g. "\Users\micha\file". Concatenated onto the GLOBALROOT device path.
	return dev + abs[len(vol):]
}

func (v *vssSnapshot) cleanup() {
	for vol, id := range v.shadowID {
		if err := deleteShadow(id); err != nil && v.logf != nil {
			v.logf("warning: failed to delete VSS shadow for %s (%s): %v", vol, id, err)
		}
	}
	v.shadowID = map[string]string{}
}

// createShadow makes a ClientAccessible shadow copy of the given volume ("C:")
// and returns its WMI ID and GLOBALROOT device path.
func createShadow(volume string) (id, device string, err error) {
	script := fmt.Sprintf(`$ErrorActionPreference='Stop'
$r = ([WMICLASS]'root\cimv2:Win32_ShadowCopy').Create('%s\','ClientAccessible')
if ($r.ReturnValue -ne 0) { Write-Error ("ShadowCopy.Create returned " + $r.ReturnValue); exit 1 }
$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
Write-Output ($r.ShadowID + '<<SEP>>' + $s.DeviceObject)`, volume)
	out, err := runPS(script)
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(strings.TrimSpace(out), "<<SEP>>", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", "", fmt.Errorf("unexpected shadow create output: %q", out)
	}
	// DeviceObject is \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN (no trailing sep).
	return parts[0], parts[1], nil
}

func deleteShadow(id string) error {
	script := fmt.Sprintf(`$ErrorActionPreference='Stop'
Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq '%s' } | Remove-CimInstance`, id)
	_, err := runPS(script)
	return err
}

func runPS(script string) (string, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
