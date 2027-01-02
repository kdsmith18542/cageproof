package docker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/kdsmith18542/cageproof/internal/runtime"
)

// fakeClient serves canned inspections through the read-only interface.
type fakeClient struct {
	os              string
	containers      map[string]container.InspectResponse
	networkErr      error
	listed          []string
	listErr         error
	lastListOptions client.ContainerListOptions
}

func (f *fakeClient) ServerVersion(context.Context, client.ServerVersionOptions) (client.ServerVersionResult, error) {
	return client.ServerVersionResult{Version: "29.10.2", Os: f.os}, nil
}

func (f *fakeClient) ContainerList(_ context.Context, options client.ContainerListOptions) (client.ContainerListResult, error) {
	f.lastListOptions = options
	if f.listErr != nil {
		return client.ContainerListResult{}, f.listErr
	}
	items := make([]container.Summary, 0, len(f.listed))
	for _, id := range f.listed {
		items = append(items, container.Summary{ID: id})
	}
	return client.ContainerListResult{Items: items}, nil
}

func (f *fakeClient) ContainerInspect(_ context.Context, name string, _ client.ContainerInspectOptions) (client.ContainerInspectResult, error) {
	found, ok := f.containers[name]
	if !ok {
		return client.ContainerInspectResult{}, errors.New("no such container")
	}
	return client.ContainerInspectResult{Container: found}, nil
}

func (f *fakeClient) NetworkInspect(_ context.Context, id string, _ client.NetworkInspectOptions) (client.NetworkInspectResult, error) {
	if f.networkErr != nil {
		return client.NetworkInspectResult{}, f.networkErr
	}
	return client.NetworkInspectResult{Network: network.Inspect{Network: network.Network{
		ID: id, Name: "private", Driver: "bridge", Internal: true,
	}}}, nil
}

func (f *fakeClient) Close() error { return nil }

func runningContainer(id, name, image string) container.InspectResponse {
	return container.InspectResponse{
		ID: id, Name: "/" + name, Image: image,
		State:      &container.State{Running: true, Status: container.StateRunning},
		Config:     &container.Config{User: "1000", Env: []string{"TOKEN=secret-env"}, Cmd: []string{"run"}, Labels: map[string]string{"k": "secret-label"}},
		HostConfig: &container.HostConfig{NetworkMode: "net-id", MaskedPaths: []string{}, ReadonlyPaths: []string{"/proc/sys"}},
		NetworkSettings: &container.NetworkSettings{
			Networks: map[string]*network.EndpointSettings{"private": {NetworkID: "net-id"}},
		},
	}
}

func TestInspectorReadsSettingsOutsideTheFixture(t *testing.T) {
	first := runningContainer("id-1", "web", testImageID)
	first.HostConfig.PidMode = "host"
	first.HostConfig.IpcMode = "container:abc"
	first.HostConfig.UTSMode = "host"
	first.HostConfig.UsernsMode = "host"
	first.HostConfig.CgroupnsMode = "host"
	first.HostConfig.DeviceRequests = []container.DeviceRequest{{Driver: "cdi", DeviceIDs: []string{"gpu=all"}}}
	first.HostConfig.DeviceCgroupRules = []string{"c 1:3 rwm"}
	first.HostConfig.GroupAdd = []string{"docker"}
	first.HostConfig.SecurityOpt = []string{
		"no-new-privileges",
		`seccomp={"defaultAction":"SCMP_ACT_ERRNO"}`,
		`SECCOMP={"defaultAction":"SCMP_ACT_ERRNO","secret":"planted"}`,
		`Seccomp:{"defaultAction":"SCMP_ACT_ERRNO","secret":"planted"}`,
	}
	second := runningContainer("id-2", "worker", "sha256:"+strings.Repeat("b", 64))
	inspector := &Inspector{cli: &fakeClient{os: "linux", containers: map[string]container.InspectResponse{"web": first, "id-2": second}}}

	obs, err := inspector.Prepare(t.Context(), runtime.Request{Containers: []string{"web", "id-2"}})
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if len(obs.Sandboxes) != 2 || obs.Sandboxes[0].Name != "web" || obs.Sandboxes[1].Name != "worker" {
		t.Fatalf("unexpected sandboxes: %+v", obs.Sandboxes)
	}
	web := obs.Sandboxes[0]
	if web.PIDMode != "host" || web.IPCMode != "container:abc" || web.UTSMode != "host" || web.UserNSMode != "host" ||
		web.CgroupNSMode != "host" || len(web.DeviceRequests) != 1 || len(web.DeviceCgroupRules) != 1 ||
		len(web.GroupAdd) != 1 || web.GroupAdd[0] != "docker" || web.MaskedPaths == nil || len(web.MaskedPaths) != 0 {
		t.Fatalf("settings were not read: %+v", web)
	}
	if web.Command != nil {
		t.Errorf("Command = %v, want it left out", web.Command)
	}
	if web.NetworkMode != "private" {
		t.Errorf("NetworkMode = %q, want the network's name", web.NetworkMode)
	}
	if len(web.SecurityOpt) != 4 || web.SecurityOpt[0] != "no-new-privileges" {
		t.Fatalf("SecurityOpt = %v, want original count with no-new-privileges intact", web.SecurityOpt)
	}
	for _, option := range web.SecurityOpt[1:] {
		if !strings.HasPrefix(option, "seccomp=custom-profile-sha256-") {
			t.Errorf("SecurityOpt = %v, want every inline profile replaced by its digest", web.SecurityOpt)
		}
	}
	if strings.Contains(strings.Join(web.SecurityOpt, " "), "planted") {
		t.Errorf("SecurityOpt = %v, inline profile contents leaked", web.SecurityOpt)
	}
	if _, err := runtime.ComputeConfigurationDigest(obs); err != nil {
		t.Errorf("ComputeConfigurationDigest() error = %v", err)
	}
}

func TestInspectorSelectsComposeProjectContainers(t *testing.T) {
	first := runningContainer("id-1", "web", testImageID)
	second := runningContainer("id-2", "worker", testImageID)
	client := &fakeClient{
		os: "linux", containers: map[string]container.InspectResponse{"id-1": first, "id-2": second},
		listed: []string{"id-2", "id-1"},
	}
	inspector := &Inspector{cli: client}
	obs, err := inspector.Prepare(t.Context(), runtime.Request{ComposeProject: "sandbox"})
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if len(obs.Sandboxes) != 2 || obs.Sandboxes[0].Name != "web" || obs.Sandboxes[1].Name != "worker" {
		t.Fatalf("unexpected sandboxes: %+v", obs.Sandboxes)
	}
	values := client.lastListOptions.Filters["label"]
	if !values["com.docker.compose.project=sandbox"] {
		t.Fatalf("ContainerList label filters = %v, want compose project filter", values)
	}
}

func TestInspectorComposeProjectFailsClosed(t *testing.T) {
	containers := map[string]container.InspectResponse{"id-1": runningContainer("id-1", "web", testImageID)}
	tests := map[string]struct {
		client  *fakeClient
		request runtime.Request
		want    string
	}{
		"no containers": {&fakeClient{os: "linux", containers: containers}, runtime.Request{ComposeProject: "sandbox"}, "no running containers found"},
		"list error": {&fakeClient{os: "linux", containers: containers, listErr: errors.New("daemon refused")},
			runtime.Request{ComposeProject: "sandbox"}, "list Compose project"},
		"invalid project": {&fakeClient{os: "linux", containers: containers},
			runtime.Request{ComposeProject: "Bad Name"}, "invalid Compose project name"},
		"combined selector": {&fakeClient{os: "linux", containers: containers},
			runtime.Request{ComposeProject: "sandbox", Containers: []string{"web"}}, "cannot be combined"},
		"empty container id": {&fakeClient{os: "linux", containers: containers, listed: []string{""}},
			runtime.Request{ComposeProject: "sandbox"}, "no ID"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := (&Inspector{cli: test.client}).Prepare(t.Context(), test.request)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Prepare() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestInspectorFailsClosed(t *testing.T) {
	stopped := runningContainer("id-2", "stopped", testImageID)
	stopped.State = &container.State{Status: container.StateExited}
	incomplete := runningContainer("id-3", "incomplete", testImageID)
	incomplete.HostConfig = nil
	containers := map[string]container.InspectResponse{
		"web": runningContainer("id-1", "web", testImageID), "id-1": runningContainer("id-1", "web", testImageID),
		"stopped": stopped, "incomplete": incomplete, "empty": {},
	}
	tests := map[string]struct {
		client     fakeClient
		containers []string
		want       string
	}{
		"no containers":     {fakeClient{os: "linux"}, nil, "at least one container"},
		"missing":           {fakeClient{os: "linux"}, []string{"web", "gone"}, `inspect container "gone"`},
		"stopped":           {fakeClient{os: "linux"}, []string{"web", "stopped"}, "not running"},
		"incomplete":        {fakeClient{os: "linux"}, []string{"incomplete"}, "incomplete container inspection"},
		"no identity":       {fakeClient{os: "linux"}, []string{"empty"}, "no ID or name"},
		"named twice":       {fakeClient{os: "linux"}, []string{"web", "id-1"}, "same container"},
		"windows daemon":    {fakeClient{os: "windows"}, []string{"web"}, "requires a Linux"},
		"network not found": {fakeClient{os: "linux", networkErr: errors.New("gone")}, []string{"web"}, "inspect attached network"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.client.containers = containers
			_, err := (&Inspector{cli: &test.client}).Prepare(t.Context(), runtime.Request{Containers: test.containers})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Prepare() error = %v, want %q", err, test.want)
			}
		})
	}
}
