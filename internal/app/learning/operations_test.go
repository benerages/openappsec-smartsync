// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package learning

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"openappsec.io/errors"
	"openappsec.io/smartsync-service/models"
)

// memory keeps the files; those in gone are listed, but no longer there, and those with unreadable in the path give an error
type memory struct {
	mu         sync.Mutex
	files      map[string]string
	gone       []string
	unreadable string
}

func (m *memory) GetFileRaw(_ context.Context, _ string, path string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unreadable != "" && strings.Contains(path, m.unreadable) {
		return nil, false, errors.Errorf("get %v failed, status: 500", path)
	}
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
	if err := json.Unmarshal(data, out); err != nil {
		return false, errors.Wrap(err, "failed to unmarshal").SetClass(errors.ClassBadInput)
	}
	return false, nil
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
	}, gone: []string{"T/A/Indicators/Confidence/window_1_1/agent2/data.data"}}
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

func TestDecisionsGoBeforeScannerDetection(t *testing.T) {
	const all, benign = `["1","2","3"]`, `{"decision":"benign","eventType":%q,"eventTitle":%q}`
	source := func(name string) string { return fmt.Sprintf(benign, "source", name) }
	for name, test := range map[string]struct {
		sources, scanners, decisions string
		want                         bool
	}{
		"scanners":                             {all, "123", "", false},
		"benign parameter":                     {all, "123", fmt.Sprintf(benign, "parameterName", "q"), true},
		"benign parameter, few sources":        {`["1"]`, "1", fmt.Sprintf(benign, "parameterName", "q"), false},
		"benign sources":                       {all, "123", source("1") + "," + source("2") + "," + source("3"), true},
		"one benign source":                    {`["1"]`, "1", source("1"), true},
		"a benign source and another scanner":  {`["1","2"]`, "12", source("1"), true},
		"a scanner and another source, benign": {`["1","2"]`, "1", source("3"), false},
	} {
		var monitor []string
		for _, scanner := range test.scanners {
			monitor = append(monitor, fmt.Sprintf(
				`{"key":"%c","value":[{"key":"a","value":["x"]},{"key":"b","value":["x"]},{"key":"c","value":["x"]}]}`, scanner))
		}
		m := &memory{files: map[string]string{
			state: emptyData,
			"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(test.sources, test.sources),
			"T/A/ScannersDetector/window_1_1/agent/data.data":      `{"monitor":[` + strings.Join(monitor, ",") + `]}`,
			"T/A/tuning/decisions.data":                            `{"decisions":[` + test.decisions + `]}`,
		}}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		if got := level(t, m); (got > 0) != test.want {
			t.Errorf("%v: level %v", name, got)
		}
	}
	// the scanner 2 does not count next to the benign source 1: 3 of 3 sources, not 4 of 4
	levels := []float64{}
	for _, sources := range []string{`["1"]`, `["1","2"]`} {
		m := &memory{files: map[string]string{
			state: emptyData,
			"T/A/Indicators/Confidence/window_1_1/agent/data.data": window(sources, sources),
			"T/A/ScannersDetector/window_1_1/agent/data.data": `{"monitor":[{"key":"2","value":[
				{"key":"a","value":["x"]},{"key":"b","value":["x"]},{"key":"c","value":["x"]}]}]}`,
			"T/A/tuning/decisions.data": `{"decisions":[` + source("1") + `]}`,
		}}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		levels = append(levels, level(t, m))
	}
	if levels[0] <= 0 || levels[0] != levels[1] {
		t.Errorf("levels %v, the scanner counts next to a benign source", levels)
	}
}

func TestWindowsWithoutTraffic(t *testing.T) {
	// each window has one new source; three are needed
	for name, test := range map[string]struct {
		windows string
		want    float64
	}{
		"in a row":              {"100_1 100_2 100_3", 25},
		"one is empty":          {"100_1 100_2 100_4", 25},
		"every second is empty": {"100_1 100_3 100_5", 25},
		"over midnight":         {"100_9 100_11 101_1", 25},
		"24 hours":              {"100_2 100_3 101_3", 25},
		"one is too old":        {"100_1 100_3 101_3", 0},
		"too old":               {"100_1 100_2 101_4", 0},
		"counted only once":     {"100_1 100_2 100_4 100_6 100_8 100_10", 50}, // two times three sources
	} {
		m := &memory{files: map[string]string{state: emptyData}}
		for number, id := range strings.Fields(test.windows) {
			source := fmt.Sprintf(`["%v"]`, number)
			m.files["T/A/Indicators/Confidence/window_"+id+"/agent/data.data"] = window(source, source)
			sync1(t, m, models.IndicatorsConfidence, "window_"+id)
		}
		if got := level(t, m); got != test.want {
			t.Errorf("%v: level %v instead of %v", name, got, test.want)
		}
	}
}

// learnWindows processes these windows of one source or more each, and returns the level
func learnWindows(t *testing.T, m *memory, windows ...string) float64 {
	t.Helper()
	for _, next := range windows {
		id, sources, _ := strings.Cut(next, ":")
		list := `["` + strings.ReplaceAll(sources, ",", `","`) + `"]`
		m.files["T/A/Indicators/Confidence/window_"+id+"/agent/data.data"] = window(list, list)
		sync1(t, m, models.IndicatorsConfidence, "window_"+id)
	}
	return level(t, m)
}

func TestCarriedDataCountsOnce(t *testing.T) {
	carryOn := func(id string) string { return "T/A/Indicators/Confidence/window_" + id + "/msrv/carry-on.data" }
	start := func() *memory { return &memory{files: map[string]string{state: emptyData}} }

	if got := learnWindows(t, start(), "1_1:1,2", "1_2:3", "1_4:4"); got != 25 {
		t.Errorf("after it was used: level %v instead of 25", got)
	}
	// window 2 comes after window 3, which has used the data already
	if got := learnWindows(t, start(), "1_1:1,2", "1_3:3", "1_2:4"); got != 25 {
		t.Errorf("late window: level %v instead of 25", got)
	}
	// the data of a late window is not lost
	if got := learnWindows(t, start(), "1_3:1", "1_1:2", "1_4:3"); got != 25 {
		t.Errorf("data of a late window: level %v instead of 25", got)
	}
	// a late window uses the data that waits for window 4
	if got := learnWindows(t, start(), "1_3:1,2", "1_1:3", "1_4:4"); got != 25 {
		t.Errorf("used by a late window: level %v instead of 25", got)
	}
	// a window with an unknown name does not forget the last one
	if got := learnWindows(t, start(), "1_1:1,2", "other:4", "1_3:3"); got != 25 {
		t.Errorf("after an unknown window: level %v instead of 25", got)
	}
	// version 1.1.38-1 has used the data for window 2, and does not say so
	m := start()
	m.files[carryOn("1_2")] = window(`["1","2"]`, `["1","2"]`)
	if got := learnWindows(t, m, "1_3:3"); got != 0 {
		t.Errorf("after the update: level %v instead of 0", got)
	}
	// but the data for the first window after the update counts
	m = start()
	m.files[carryOn("1_3")] = window(`["1","2"]`, `["1","2"]`)
	if got := learnWindows(t, m, "1_3:3"); got != 25 {
		t.Errorf("first window after the update: level %v instead of 25", got)
	}
}

func TestWaitingDoesNotLowerTheLevel(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	learnWindows(t, m, "1_1:1,2,3")
	for _, id := range []string{"1_2", "1_3", "1_4"} { // one source with something else, which waits
		m.files["T/A/Indicators/Confidence/window_"+id+"/agent/data.data"] =
			`{"window_logger":[{"key":"url_param#q","value":[{"key":"","value":["1"]},{"key":"y","value":["1"]}]}]}`
		sync1(t, m, models.IndicatorsConfidence, "window_"+id)
	}
	if got := level(t, m); got != 25 {
		t.Errorf("level %v instead of 25", got)
	}
}

func TestSyncWithoutDataChangesNothing(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	learnWindows(t, m, "1_1:1,2")
	before := m.files[state]
	service, _ := NewLearnService(m, noLock{})
	id := models.SyncID{TenantID: "T", AssetID: "A", Type: models.IndicatorsConfidence, WindowID: "window_1_2"}
	_ = service.ProcessSyncRequest(context.Background(), id)
	if after := m.files[state]; after != before {
		t.Errorf("changed: %v", after)
	}
	if got := learnWindows(t, m, "1_3:3"); got != 25 {
		t.Errorf("level %v instead of 25", got)
	}
}

func TestScannersOnBenignParameterWait(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData,
		"T/A/tuning/decisions.data": `{"decisions":[{"decision":"benign","eventType":"parameterName","eventTitle":"q"}]}`}}
	for number := 1; number <= 3; number++ {
		m.files[fmt.Sprintf("T/A/ScannersDetector/window_1_%v/agent/data.data", number)] = fmt.Sprintf(`{"monitor":[{"key":"%v","value":[
			{"key":"a","value":["x"]},{"key":"b","value":["x"]},{"key":"c","value":["x"]}]}]}`, number)
	}
	if got := learnWindows(t, m, "1_1:1", "1_2:2", "1_3:3"); got <= 0 {
		t.Errorf("level %v, a scanner is left out", got)
	}
}

func TestTypesAlsoSkipEmptyWindows(t *testing.T) {
	const prefix = "T/A/Type/Confidence/"
	m := &memory{files: map[string]string{prefix + "remote/confidence.data": emptyData}}
	for number, id := range []string{"window_1_10", "window_2_0"} {
		var sources []string
		for i := 0; i < 5; i++ {
			sources = append(sources, fmt.Sprintf(`"%v"`, 5*number+i))
		}
		list := strings.Join(sources, ",")
		m.files[prefix+id+"/agent/data.data"] = fmt.Sprintf(
			`{"window_logger":[{"key":"url_param#q","value":[{"key":"unknown","value":[%v]},{"key":"x","value":[%v]}]}]}`, list, list)
		sync1(t, m, models.TypesConfidence, id)
	}
	if !strings.Contains(m.files[prefix+"remote/confidence.data"], `"value":25`) {
		t.Errorf("not learned: %v", m.files[prefix+"remote/confidence.data"])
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

func TestNeverLearnedPaths(t *testing.T) {
	const never, learned = false, true
	run := func(key, decisions, before string) string {
		m := &memory{files: map[string]string{
			state: before,
			"T/A/Indicators/Confidence/window_1_1/agent/data.data": strings.Replace(
				window(`["1","2","3"]`, `["1","2","3"]`), `"url_param#q"`, strconv.Quote(key), 1),
			"T/A/tuning/decisions.data": `{"decisions":[` + decisions + `]}`,
		}}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		return m.files[state]
	}
	for key, want := range map[string]bool{
		"url#/.env":            never,
		"url#/.env.production": never,
		"url#/.git/config":     never,
		"url#/.git/logs/HEAD":  never,
		"url#/.ssh/id_rsa":     never,
		"url#/.svn":            never,
		"body#/.env":           never,
		"url#/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php": never,
		// other ways to write the same path
		"url#//.env":            never,
		"url#/%2eenv":           never,
		"url#/.%65nv":           never,
		"url#/.ENV":             never,
		"url#/a/../.git/config": never,
		"url#/%252eenv":         never,
		"url#/%2essh/100%":      never,
		`url#/.git\config`:      never,
		"url#/..;/.env":         never,
		"url#/.env;a=1":         never,
		"body#/.env.#base64":    never,
		"url#/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php/x": never,

		"url#/":                               learned,
		"url#/.environment":                   learned,
		"url#/.env.example":                   learned,
		"url#/.git/HEAD":                      learned,
		"url#/.git/info/refs":                 learned,
		"url#/.sshkeys":                       learned,
		"url#/.ssh/../login":                  learned,
		"url#/login;/.env/x":                  learned,
		"url#/.well-known/openid":             learned,
		"url#/user/project/src/branch/x/.env": learned,
		"url#/user/project.git/config":        learned,
		"url#/wp-config.php":                  learned,
		"url#/wp-login.php":                   learned,
		"url#/%zz":                            learned,
		"url_param#/.env":                     learned,
		"url_param#.env":                      learned,
		"header#x":                            learned,
	} {
		if got := strings.Contains(run(key, "", emptyData), `"x"`); got != want {
			t.Errorf("%v: learned %v instead of %v", key, got, want)
		}
	}

	// what was learned before is removed, also if the window has nothing about it, and the rest stays
	const before = `{"version":1,
		"confidence_set":[{"key":"url#/.env","value":{"first":["set1"],"second":0}},{"key":"url#/a","value":{"first":["set2"],"second":0}}],
		"confidence_levels":[{"key":"url#/.git/config","value":[{"key":"level1","value":81}]},{"key":"url#/a","value":[{"key":"level2","value":81}]}]}`
	check := func(name, after string, want ...string) {
		t.Helper()
		for _, value := range []string{"x", "set1", "set2", "level1", "level2"} {
			if got := strings.Contains(after, strconv.Quote(value)); got != slices.Contains(want, value) {
				t.Errorf("%v: %v is there: %v", name, value, got)
			}
		}
	}
	check("another key", run("url_param#q", "", before), "x", "set2", "level2")
	check("a path of the list", run("url#/.env", "", before), "set2", "level2")
	check("benign", run("url#/.env", `{"decision":"benign","eventType":"parameterName","eventTitle":"/.env"}`, before),
		"x", "set1", "set2", "level2")
	t.Setenv("LEARN_ALL_PATHS", "true")
	check("turned off", run("url#/.env", "", before), "x", "set1", "set2", "level1", "level2")
}

func TestNeverLearnedPathsDoNotWait(t *testing.T) {
	for _, syncType := range []models.SyncType{models.IndicatorsConfidence, models.TypesConfidence} {
		dir := fmt.Sprintf("T/A/%v/", syncType)
		one := strings.Replace(window(`["1"]`, `["1"]`), "url_param#q", "body#/.env", 1)
		m := &memory{files: map[string]string{
			dir + "remote/confidence.data":        `{"version":1,"last_window":13}`,
			dir + "window_1_2/agent/data.data":    one,
			dir + "window_1_2/msrv/carry-on.data": one, // of a version before the list
		}}
		sync1(t, m, syncType, "window_1_2")
		if data, ok := m.files[dir+"window_1_3/msrv/carry-on.data"]; ok {
			t.Errorf("%v: carried on: %v", syncType, data)
		}
	}
}

// scanner is the data of a source that sends the same to three parameters
func scanner(source string) string {
	return fmt.Sprintf(`{"monitor":[{"key":%q,"value":[
		{"key":"a","value":["x"]},{"key":"b","value":["x"]},{"key":"c","value":["x"]}]}]}`, source)
}

func TestCarriedDataGetsTooOld(t *testing.T) {
	const other = `{"window_logger":[{"key":"other","value":[{"key":"","value":["z"]},{"key":"y","value":["z"]}]}]}`
	for name, test := range map[string]struct {
		sources map[int]string // window -> source; the other windows only have other traffic
		want    float64
	}{
		"days apart":              {map[int]string{1200: "1", 1220: "2", 1240: "3"}, 0},
		"one is too old":          {map[int]string{1200: "1", 1212: "2", 1214: "3"}, 0},
		"within 24 hours":         {map[int]string{1200: "1", 1206: "2", 1213: "3"}, 25},
		"the first one came back": {map[int]string{1200: "1", 1210: "1", 1211: "2", 1222: "3"}, 25},
	} {
		m := &memory{files: map[string]string{state: emptyData}}
		for number := 1200; number <= 1240; number++ {
			id := fmt.Sprintf("window_%d_%d", number/12, number%12)
			data := other
			if source, ok := test.sources[number]; ok {
				data = window(`["`+source+`"]`, `["`+source+`"]`)
			}
			m.files["T/A/Indicators/Confidence/"+id+"/agent/data.data"] = data
			sync1(t, m, models.IndicatorsConfidence, id)
		}
		if got := level(t, m); got != test.want {
			t.Errorf("%v: level %v instead of %v", name, got, test.want)
		}
	}
}

func TestDamagedScannerStateIsReplaced(t *testing.T) {
	const scanners = "T/A/ScannersDetector/remote/state.data"
	for _, damaged := range []string{"", "{", `{"LastMonitors":[{"Monitor":{"9":{"a":{"x":true}}}},7]}`} {
		m := &memory{files: map[string]string{state: emptyData, scanners: damaged,
			"T/A/ScannersDetector/window_1_1/agent/data.data": scanner("1")}}
		if got := learnWindows(t, m, "1_1:1,2,3"); got != 0 {
			t.Errorf("%q: level %v, the scanner counts as a source", damaged, got)
		}
		if saved := m.files[scanners]; !json.Valid([]byte(saved)) || !strings.Contains(saved, `"1"`) || strings.Contains(saved, `"9"`) {
			t.Errorf("%q: not replaced: %q", damaged, saved)
		}
	}
}

func TestUnreadableScannerStateIsKept(t *testing.T) {
	const scanners = "T/A/ScannersDetector/remote/state.data"
	m := &memory{files: map[string]string{state: emptyData, scanners: "kept"}, unreadable: scanners}
	learnWindows(t, m, "1_1:1,2,3")
	if got := m.files[scanners]; got != "kept" {
		t.Errorf("replaced: %v", got)
	}
}

func TestKnownScannersStayOut(t *testing.T) {
	const second = "T/A/ScannersDetector/window_1_2/agent/data.data"
	for name, unreadable := range map[string]string{"damaged": "", "unreadable": second} {
		m := &memory{unreadable: unreadable, files: map[string]string{state: emptyData,
			"T/A/ScannersDetector/window_1_1/agent/data.data": scanner("1"), second: ""}}
		if got := learnWindows(t, m, "1_1:1", "1_2:1,2,3"); got != 0 {
			t.Errorf("%v: level %v, the known scanner counts as a source", name, got)
		}
	}
}

func TestUnreadableCarriedDataIsNotLost(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	learnWindows(t, m, "1_1:1")
	m.files["T/A/Indicators/Confidence/window_1_2/agent/data.data"] = window(`["2"]`, `["2"]`)
	m.unreadable = "carry-on"
	service, _ := NewLearnService(m, noLock{})
	id := models.SyncID{TenantID: "T", AssetID: "A", Type: models.IndicatorsConfidence, WindowID: "window_1_2"}
	if err := service.ProcessSyncRequest(context.Background(), id); err == nil {
		t.Error("no error")
	}
	m.unreadable = ""
	if got := learnWindows(t, m, "1_2:2", "1_3:3"); got != 25 {
		t.Errorf("level %v instead of 25", got)
	}
}

func TestDamagedCarriedDataDoesNotStopLearning(t *testing.T) {
	for _, damaged := range []string{"", `{"window_logger":[{"key":"url_param#q","value":[{"key":"x","value":["8"]},7]}]}`} {
		m := &memory{files: map[string]string{state: emptyData}}
		learnWindows(t, m, "1_1:1")
		m.files["T/A/Indicators/Confidence/window_1_2/msrv/carry-on.data"] = damaged
		if got := learnWindows(t, m, "1_2:2,3", "1_3:4"); got != 25 {
			t.Errorf("%q: level %v instead of 25", damaged, got)
		}
	}
}

func TestLevelIsNeverNegative(t *testing.T) {
	const before = `{"version":1,"confidence_set":[],"confidence_levels":[{"key":"url_param#q","value":[{"key":"x","value":-1680}]}]}`
	for name, data := range map[string]string{"new": emptyData, "saved by an earlier version": before} {
		m := &memory{files: map[string]string{state: data}}
		for i := 1; i <= 3; i++ {
			id := fmt.Sprintf("window_1_%v", i)
			m.files["T/A/Indicators/Confidence/"+id+"/agent/data.data"] = window(`["1","2","3","4"]`, `["1"]`)
			m.files["T/A/ScannersDetector/"+id+"/agent/data.data"] = scanner("1")
			sync1(t, m, models.IndicatorsConfidence, id)
			if got := level(t, m); got != 0 {
				t.Errorf("%v: level %v instead of 0", name, got)
			}
		}
		if got := learnWindows(t, m, "1_4:5,6,7"); got != 25 {
			t.Errorf("%v: level %v instead of 25", name, got)
		}
	}
}

func TestOnlyEnoughSourcesLowerTheLevel(t *testing.T) {
	const learned = `{"version":1,"confidence_set":[],"confidence_levels":[{"key":"url_param#q","value":[{"key":"x","value":75}]}]}`
	for name, test := range map[string]struct {
		sources, scanner string
		want             float64
	}{
		"one":                         {`["1"]`, "", 75},
		"two":                         {`["1","2"]`, "", 75},
		"three":                       {`["1","2","3"]`, "", 60},
		"three, one of them scanning": {`["1","2","3"]`, "1", 75},
	} {
		m := &memory{files: map[string]string{state: learned, "T/A/Indicators/Confidence/window_1_1/agent/data.data": fmt.Sprintf(
			`{"window_logger":[{"key":"url_param#q","value":[{"key":"","value":%v}]}]}`, test.sources)}}
		if test.scanner != "" {
			m.files["T/A/ScannersDetector/window_1_1/agent/data.data"] = scanner(test.scanner)
		}
		sync1(t, m, models.IndicatorsConfidence, "window_1_1")
		if got := level(t, m); got != test.want {
			t.Errorf("%v: level %v instead of %v", name, got, test.want)
		}
	}
}

// central is the data of a window with the indicator "x" of the parameter q, seen from these sources
func central(sources string) string {
	return fmt.Sprintf(`{"unifiedIndicators":{"trustedSources":[],"logger":{"url_param#q":{
		"totalSources":%v,"indicators":{"x":%v},"types":{}}}}}`, sources, sources)
}

func TestCentralDataWithoutContent(t *testing.T) {
	for _, empty := range []string{`{}`, `{"unifiedIndicators":null}`} {
		m := &memory{files: map[string]string{state: emptyData,
			"T/A/CentralizedData/window_1_1/agent1/data.data": empty,
			"T/A/CentralizedData/window_1_1/agent2/data.data": central(`["1","2","3"]`)}}
		sync1(t, m, models.CentralizedData, "window_1_1")
		if got := level(t, m); got != 25 {
			t.Errorf("%v: level %v instead of 25", empty, got)
		}
	}
}

func TestCentralDataIsCarriedOn(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	for number := 1; number <= 3; number++ {
		id := fmt.Sprintf("window_1_%v", number)
		m.files["T/A/CentralizedData/"+id+"/agent/data.data"] = central(fmt.Sprintf(`["%v"]`, number))
		sync1(t, m, models.CentralizedData, id)
	}
	if got := level(t, m); got != 25 {
		t.Errorf("level %v instead of 25", got)
	}
}

func TestCentralDataWithoutScannerState(t *testing.T) {
	const scanners = "T/A/ScannersDetector/remote/state.data"
	for name, unreadable := range map[string]string{"damaged": "", "unreadable": scanners} {
		m := &memory{unreadable: unreadable, files: map[string]string{state: emptyData, scanners: "",
			"T/A/CentralizedData/window_1_1/agent/data.data": central(`["1","2","3"]`)}}
		sync1(t, m, models.CentralizedData, "window_1_1")
		if got := level(t, m); got != 25 {
			t.Errorf("%v: level %v instead of 25", name, got)
		}
	}
}

func TestVeryLateWindowStaysAlone(t *testing.T) {
	m := &memory{files: map[string]string{state: emptyData}}
	if got := learnWindows(t, m, "101_8:1,2", "100_0:3"); got != 0 {
		t.Errorf("level %v, sources of more than 24 hours apart count together", got)
	}
	if got := learnWindows(t, m, "101_9:4"); got != 25 {
		t.Errorf("level %v instead of 25, the late window took the waiting data", got)
	}
}
