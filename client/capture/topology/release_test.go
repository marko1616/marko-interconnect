package topology

import "testing"

func TestReleaseEvidence(t *testing.T) {
	const guid = "{9425BBF9-D7CD-CEAC-E9F8-F6FBA561E9CA}"
	const id = `SWD\WINTUN\` + guid
	for _, a := range []Adapter{{Name: validInterconnName, Guid: "replacement"}, {Name: "renamed", Guid: guid}} {
		if CheckRelease(validInterconnName, []Adapter{a}, nil) == nil {
			t.Fatal("identity still present")
		}
	}
	for _, d := range []PnPDevice{{InstanceID: id, Present: true}, {InstanceID: id, DevNodeError: 1}, {WintunName: validInterconnName, Started: true}} {
		if CheckRelease(validInterconnName, nil, []PnPDevice{d}) == nil {
			t.Fatal("devnode not confirmed gone")
		}
	}
	if err := CheckRelease(validInterconnName, []Adapter{{Name: "wg0"}}, []PnPDevice{{InstanceID: id, DevNodeError: CRNoSuchDevNode}, {InstanceID: wg0ID, Present: true}}); err != nil {
		t.Fatal(err)
	}
	if CheckRelease("wg0", nil, nil) == nil {
		t.Fatal("foreign identity accepted")
	}
}
