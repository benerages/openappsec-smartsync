// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package learning

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"openappsec.io/errors"
	"openappsec.io/smartsync-service/models"
)

// memory keeps the files; those in gone are listed, but no longer there
type memory struct {
	mu    sync.Mutex
	files map[string]string
	gone  []string
}

func (m *memory) GetFileRaw(_ context.Context, _ string, path string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[strings.TrimPrefix(path, "/")]
	if !ok {
		return nil, false, errors.Errorf("file %v not found", path).SetClass(errors.ClassNotFound)
	}
	return []byte(data), false, nil
}

func (m *memory) GetFile(ctx context.Context, tenantID string, path string, out interface{}) (bool, error) {
	data, _, err := m.GetFileRaw(ctx, tenantID, path)
	if err != nil {
		return false, errors.Wrap(err, "failed to get file")
	}
	return false, json.Unmarshal(data, out)
}

func (m *memory) PostFile(_ context.Context, _ string, path string, _ bool, data interface{}) error {
	content, err := json.Marshal(data)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[strings.TrimPrefix(path, "/")] = string(content)
	return err
}

func (m *memory) GetFilesList(_ context.Context, id models.SyncID) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := fmt.Sprintf("%v/%v/%v/%v/", id.TenantID, id.AssetID, id.Type, id.WindowID)
	var list []string
	for _, path := range m.gone {
		if strings.HasPrefix(path, prefix) {
			list = append(list, path)
		}
	}
	for path := range m.files {
		if strings.HasPrefix(path, prefix) {
			list = append(list, path)
		}
	}
	return list, nil
}

type noLock struct{}

func (noLock) Lock(context.Context, string) bool    { return true }
func (noLock) Unlock(context.Context, string) error { return nil }

const (
	state     = "T/A/Indicators/Confidence/remote/confidence.data"
	emptyData = `{"version":1,"confidence_set":[],"confidence_levels":[]}`
)

// window has the indicator "x" of the parameter q: seen from these sources, of all sources
func window(all, seen string) string {
	return fmt.Sprintf(`{"window_logger":[{"key":"url_param#q","value":[{"key":"","value":%v},{"key":"x","value":%v}]}]}`,
		all, seen)
}

func level(t *testing.T, m *memory) float64 {
	t.Helper()
	var data struct {
		Levels []struct {
			Value []struct {
				Key   string  `json:"key"`
				Value float64 `json:"value"`
			} `json:"value"`
		} `json:"confidence_levels"`
	}
	if err := json.Unmarshal([]byte(m.files[state]), &data); err != nil {
		t.Fatal(err)
	}
	for _, key := range data.Levels {
		for _, value := range key.Value {
			if value.Key == "x" {
				return value.Value
			}
		}
	}
	return 0
}

func sync1(t *testing.T, m *memory, syncType models.SyncType, windowID string) {
	t.Helper()
	service, _ := NewLearnService(m, noLock{})
	id := models.SyncID{TenantID: "T", AssetID: "A", Type: syncType, WindowID: windowID}
	if err := service.ProcessSyncRequest(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestMissingFileDoesNotLoseTheWindow(t *testing.T) {
	m := &memory{files: map[string]string{
		state: emptyData,
		"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(`["1","2","3"]`, `["1","2","3"]`),
	}, gone: []string{"T/A/Indicators/Confidence/window_1_1/msrv/carry-on.data"}}
	sync1(t, m, models.IndicatorsConfidence, "window_1_1")
	if got := level(t, m); got <= 0 {
		t.Errorf("level %v, the data of the agent is lost", got)
	}
}

func TestBenignParameter(t *testing.T) {
	for _, eventType := range []string{"parameterName", "parametername", "url", ""} {
		m := &memory{files: map[string]string{
			state: emptyData,
			"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(`["1","2","3"]`, `["1"]`),
			"T/A/tuning/decisions.data": fmt.Sprintf(
				`{"decisions":[{"decision":"benign","eventType":%q,"eventTitle":"q"}]}`, eventType),
		}}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		if got, want := level(t, m) > 0, strings.EqualFold(eventType, "parameterName"); got != want {
			t.Errorf("type %q: learned %v instead of %v", eventType, got, want)
		}
	}
}

func TestScannerIsNoSource(t *testing.T) {
	m := &memory{files: map[string]string{
		state: emptyData,
		"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(`["1","2","3"]`, `["1","2","3"]`),
		"T/A/ScannersDetector/window_1_1/agent/data.data": `{"monitor":[{"key":"1","value":[
			{"key":"a","value":["x"]},{"key":"b","value":["x"]},{"key":"c","value":["x"]}]}]}`,
	}}
	sync1(t, m, models.IndicatorsConfidence, "window_1_1")
	if got := level(t, m); got != 0 {
		t.Errorf("level %v, the scanner counts as a source", got)
	}
	if _, ok := m.files["T/A/ScannersDetector/remote/state.data"]; !ok {
		t.Error("the state of the scanners detector is not saved")
	}
}

func TestBrokenScannerDataDoesNotStopLearning(t *testing.T) {
	for _, path := range []string{"remote/state.data", "window_1_1/agent/data.data"} {
		m := &memory{files: map[string]string{
			state: emptyData,
			"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(`["1","2","3"]`, `["1","2","3"]`),
			"T/A/ScannersDetector/" + path:                         "",
		}}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		if got := level(t, m); got <= 0 {
			t.Errorf("%v: level %v, nothing is learned", path, got)
		}
	}
}

func TestStateStaysWhenAllFilesAreGone(t *testing.T) {
	const scanners = "T/A/ScannersDetector/remote/state.data"
	m := &memory{files: map[string]string{state: "{}", scanners: "{}"}, gone: []string{
		"T/A/Indicators/Confidence/window_1_1/agent/data.data", "T/A/ScannersDetector/window_1_1/agent/data.data"}}
	service, _ := NewLearnService(m, noLock{})
	id := models.SyncID{TenantID: "T", AssetID: "A", Type: models.IndicatorsConfidence, WindowID: "window_1_1"}
	if err := service.ProcessSyncRequest(context.Background(), id); err == nil {
		t.Error("no error without any data")
	}
	if m.files[state] != "{}" || m.files[scanners] != "{}" {
		t.Errorf("a state was changed: %v", m.files)
	}
}

func TestScannerWindowsStayApart(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	for number, key := range []string{"a", "b"} {
		id := fmt.Sprintf("window_1_%v", number)
		m.files["T/A/Indicators/Confidence/"+id+"/agent/data.data"] = window(`["1"]`, `["1"]`)
		m.files["T/A/ScannersDetector/"+id+"/agent/data.data"] = fmt.Sprintf(
			`{"monitor":[{"key":"1","value":[{"key":%q,"value":["x"]}]}]}`, key)
		sync1(t, m, models.IndicatorsConfidence, id)
	}
	if got := strings.Count(m.files["T/A/ScannersDetector/remote/state.data"], `"b"`); got != 1 {
		t.Errorf("the second window is there %v times: %v", got, m.files["T/A/ScannersDetector/remote/state.data"])
	}
}

func TestCarryOnGoesToTheNextWindowOfTheAgent(t *testing.T) {
	for _, syncType := range []models.SyncType{models.IndicatorsConfidence, models.TypesConfidence} {
		prefix := fmt.Sprintf("T/A/%v/", syncType)
		m := &memory{files: map[string]string{
			prefix + "remote/confidence.data": emptyData,
			// the agent has twelve windows a day, 0 to 11
			prefix + "window_1_11/agent/data.data": `{"window_logger":[{"key":"url_param#q","value":[
				{"key":"","value":["1"]},{"key":"unknown","value":["1"]},{"key":"x","value":["1"]}]}]}`,
		}}
		sync1(t, m, syncType, "window_1_11")
		if _, ok := m.files[prefix+"window_2_0/msrv/carry-on.data"]; !ok {
			t.Errorf("%v: no data for window_2_0: %v", syncType, m.files)
		}
	}
}
