// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package s3repository

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"openappsec.io/errors"
)

type configuration string

func (c configuration) GetString(string) (string, error) { return string(c), nil }

// storage answers with these statuses one after the other, and with the content for 200
func storage(t *testing.T, content string, statuses ...int) (*Adapter, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		status := statuses[min(int(requests.Add(1)), len(statuses))-1]
		writer.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = writer.Write([]byte(content))
		}
	}))
	t.Cleanup(server.Close)
	adapter, err := NewAdapter(configuration(strings.TrimPrefix(server.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}
	return adapter, &requests
}

func TestDamagedFiles(t *testing.T) {
	for _, content := range []string{"", "{", `{"a":"text"}`, "\x1f\x8b", "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03damaged"} {
		adapter, _ := storage(t, content, http.StatusOK)
		var out struct{ A int }
		_, err := adapter.GetFile(context.Background(), "T", "/file", &out)
		if !errors.IsClass(err, errors.ClassBadInput) {
			t.Errorf("%q: not recognized as damaged: %v", content, err)
		}
	}
}

func TestReadErrors(t *testing.T) {
	for name, test := range map[string]struct {
		statuses []int
		requests int32
		ok       bool
	}{
		"brief":     {[]int{500, 200}, 2, true},
		"lasting":   {[]int{503}, maxRetries, false},
		"not found": {[]int{404}, 1, false},
		"forbidden": {[]int{403}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, requests := storage(t, `{"a":1}`, test.statuses...)
			var out struct{ A int }
			_, err := adapter.GetFile(context.Background(), "T", "/file", &out)
			if (err == nil) != test.ok || requests.Load() != test.requests {
				t.Errorf("%v requests, error %v", requests.Load(), err)
			}
			if errors.IsClass(err, errors.ClassBadInput) {
				t.Errorf("a file that was not read is not damaged: %v", err)
			}
			if got := errors.IsClass(err, errors.ClassNotFound); got != (name == "not found") {
				t.Errorf("not found: %v", got)
			}
		})
	}
}

func TestNoSecondAttemptAfterATimeout(t *testing.T) { // the limit is two minutes, longer than that the lock does not last
	var requests atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		<-release
	}))
	defer server.Close()
	defer close(release)
	adapter, err := NewAdapter(configuration(strings.TrimPrefix(server.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}
	adapter.HTTPClient.Timeout = 100 * time.Millisecond
	if _, err := adapter.GetFile(context.Background(), "T", "/file", &struct{}{}); err == nil || requests.Load() != 1 {
		t.Errorf("%v requests, error %v", requests.Load(), err)
	}
}
