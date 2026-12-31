package main

import "testing"

func TestOnlyOurOwnMachineIsAFarm(t *testing.T) {
	for _, a := range []string{"http://127.0.0.1:1", "http://127.0.0.1:8000", "http://127.0.0.1:65535"} {
		if got, err := parseOrigin(a); err != nil || got != a {
			t.Errorf("%q: %q, %v", a, got, err)
		}
	}
	for _, a := range []string{
		"", "bastion", "socks-proxy", "hello_world", "http_status:200", "tcp://127.0.0.1:22", "unix:/var/run/docker.sock",
		"https://127.0.0.1:8000", "http://localhost:8000", "http://127.0.0.2:8000", "http://192.168.0.1:80", "http://[::1]:8000", "http://0.0.0.0:8000",
		"http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:70000", "http://127.0.0.1:8000/", "http://127.0.0.1:8000/x",
		"http://127.0.0.1:8000?x", "http://127.0.0.1:8000#x", "http://a:b@127.0.0.1:8000", " http://127.0.0.1:8000",
		"http://127.0.0.1:08000", "http://127.0.0.1:+8000", "http://127.0.0.1:8000\n",
	} {
		if _, err := parseOrigin(a); err == nil {
			t.Errorf("%q was taken", a)
		}
	}
}
