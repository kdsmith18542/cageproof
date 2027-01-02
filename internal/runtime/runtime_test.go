package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func testDigest(char string) string {
	sum := sha256.Sum256([]byte(char))
	return hex.EncodeToString(sum[:])
}

func testPids(value int64) *int64 { return &value }

func baselineTestObservation() Observation {
	image := testDigest("image")
	network := "cageproof-0123456789abcdef-net"
	sandbox := func(index string) Sandbox {
		return Sandbox{
			Name:           "cageproof-0123456789abcdef-sandbox-" + index,
			ID:             "container-id-" + index,
			ImageID:        image,
			Command:        []string{"sleep", "3600"},
			Running:        true,
			User:           "65534:65534",
			ReadonlyRootfs: true,
			NetworkMode:    network,
			Networks:       []Network{{Name: network, Driver: "bridge", Internal: true}},
			SecurityOpt:    []string{"no-new-privileges:true"},
			CapDrop:        []string{"ALL"},
			PidsLimit:      testPids(64),
			Memory:         256 << 20,
			NanoCPUs:       500_000_000,
			IPCMode:        "private",
			MaskedPaths:    []string{"/proc/kcore"},
			ReadonlyPaths:  []string{"/proc/sys"},
		}
	}
	return Observation{
		Runtime:        "docker",
		RuntimeVersion: "28.5.2",
		ImageDigest:    image,
		Sandboxes:      []Sandbox{sandbox("0"), sandbox("1")},
	}
}

func TestNormalizeDigest(t *testing.T) {
	hexValue := testDigest("digest")
	for _, input := range []string{hexValue, "sha256:" + hexValue, "  SHA256:" + strings.ToUpper(hexValue) + "  "} {
		got, err := NormalizeDigest(input)
		if err != nil {
			t.Fatalf("NormalizeDigest(%q) error = %v", input, err)
		}
		if got != hexValue {
			t.Fatalf("NormalizeDigest(%q) = %q, want %q", input, got, hexValue)
		}
	}
	for _, input := range []string{"", "sha256:abc", strings.Repeat("g", 64), "sha512:" + hexValue} {
		if _, err := NormalizeDigest(input); err == nil {
			t.Fatalf("NormalizeDigest(%q) succeeded, want error", input)
		}
	}
}

func TestComputeConfigurationDigestStableAcrossRunNames(t *testing.T) {
	first := baselineTestObservation()
	firstDigest, err := ComputeConfigurationDigest(first)
	if err != nil {
		t.Fatalf("ComputeConfigurationDigest() error = %v", err)
	}
	if len(firstDigest) != 64 {
		t.Fatalf("digest length = %d, want 64", len(firstDigest))
	}

	second := baselineTestObservation()
	oldNetwork := second.Sandboxes[0].NetworkMode
	newNetwork := "cageproof-fedcba9876543210-net"
	for index := range second.Sandboxes {
		second.Sandboxes[index].Name = "different-name-" + string(rune('a'+index))
		second.Sandboxes[index].ID = "different-id-" + string(rune('a'+index))
		second.Sandboxes[index].NetworkMode = newNetwork
		second.Sandboxes[index].Networks[0].Name = newNetwork
	}
	if oldNetwork == newNetwork {
		t.Fatal("test setup did not change the network name")
	}
	second.RuntimeVersion = "99.0.0"
	secondDigest, err := ComputeConfigurationDigest(second)
	if err != nil {
		t.Fatalf("second ComputeConfigurationDigest() error = %v", err)
	}
	if firstDigest != secondDigest {
		t.Fatalf("run-specific names/IDs/runtime version changed configuration digest: %s vs %s", firstDigest, secondDigest)
	}

	reordered := baselineTestObservation()
	reordered.Sandboxes[0], reordered.Sandboxes[1] = reordered.Sandboxes[1], reordered.Sandboxes[0]
	reorderedDigest, err := ComputeConfigurationDigest(reordered)
	if err != nil {
		t.Fatalf("reordered ComputeConfigurationDigest() error = %v", err)
	}
	if firstDigest != reorderedDigest {
		t.Fatal("reordering sandboxes changed configuration digest")
	}
	groupOrder := baselineTestObservation()
	groupOrder.Sandboxes[0].GroupAdd = []string{"audio", "video"}
	reorderedGroups := baselineTestObservation()
	reorderedGroups.Sandboxes[0].GroupAdd = []string{"video", "audio"}
	firstGroups, err := ComputeConfigurationDigest(groupOrder)
	if err != nil {
		t.Fatalf("ComputeConfigurationDigest(groupOrder) error = %v", err)
	}
	secondGroups, err := ComputeConfigurationDigest(reorderedGroups)
	if err != nil {
		t.Fatalf("ComputeConfigurationDigest(reorderedGroups) error = %v", err)
	}
	if firstGroups != secondGroups {
		t.Fatal("reordering GroupAdd changed configuration digest")
	}
}

func TestComputeConfigurationDigestChangesWithConfiguration(t *testing.T) {
	first := baselineTestObservation()
	firstDigest, err := ComputeConfigurationDigest(first)
	if err != nil {
		t.Fatalf("ComputeConfigurationDigest() error = %v", err)
	}
	mutations := map[string]func(*Observation){
		"image": func(o *Observation) {
			o.ImageDigest = testDigest("other-image")
			for index := range o.Sandboxes {
				o.Sandboxes[index].ImageID = o.ImageDigest
			}
		},
		"privileged": func(o *Observation) { o.Sandboxes[0].Privileged = true },
		"mount": func(o *Observation) {
			o.Sandboxes[1].Mounts = []Mount{{Type: "bind", Source: "/host", Destination: "/data", RW: true}}
		},
		"network":        func(o *Observation) { o.Sandboxes[0].Networks[0].Internal = false },
		"user":           func(o *Observation) { o.Sandboxes[0].User = "0:0" },
		"pids":           func(o *Observation) { o.Sandboxes[0].PidsLimit = nil },
		"device request": func(o *Observation) { o.Sandboxes[0].DeviceRequests = []DeviceRequest{{Driver: "cdi"}} },
		"device rule":    func(o *Observation) { o.Sandboxes[0].DeviceCgroupRules = []string{"c 1:3 r"} },
		"pid mode":       func(o *Observation) { o.Sandboxes[0].PIDMode = "host" },
		"ipc mode":       func(o *Observation) { o.Sandboxes[0].IPCMode = "host" },
		"uts mode":       func(o *Observation) { o.Sandboxes[0].UTSMode = "host" },
		"userns mode":    func(o *Observation) { o.Sandboxes[0].UserNSMode = "host" },
		"cgroupns mode":  func(o *Observation) { o.Sandboxes[0].CgroupNSMode = "host" },
		"masked paths":   func(o *Observation) { o.Sandboxes[0].MaskedPaths = []string{} },
		"readonly paths": func(o *Observation) { o.Sandboxes[0].ReadonlyPaths = []string{} },
		"command":        func(o *Observation) { o.Sandboxes[0].Command = []string{"sleep", "10"} },
		"group add":      func(o *Observation) { o.Sandboxes[0].GroupAdd = []string{"0"} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := baselineTestObservation()
			mutate(&changed)
			digest, err := ComputeConfigurationDigest(changed)
			if err != nil {
				t.Fatalf("ComputeConfigurationDigest() error = %v", err)
			}
			if digest == firstDigest {
				t.Fatal("configuration mutation did not change digest")
			}
		})
	}
}

func TestComputeConfigurationDigestRejectsIncompleteObservations(t *testing.T) {
	tests := map[string]func(*Observation){
		"no runtime":    func(o *Observation) { o.Runtime = "" },
		"no sandboxes":  func(o *Observation) { o.Sandboxes = nil },
		"invalid image": func(o *Observation) { o.ImageDigest = "not-a-digest" },
		"invalid sandbox image": func(o *Observation) {
			o.Sandboxes[0].ImageID = "bad"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			obs := baselineTestObservation()
			mutate(&obs)
			if digest, err := ComputeConfigurationDigest(obs); err == nil {
				t.Fatalf("ComputeConfigurationDigest() succeeded with digest %q", digest)
			}
		})
	}
}
