package esim

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestBuildLPACArgsAllowlist(t *testing.T) {
	const iccid = "8944110068954212291"
	for _, tc := range []struct {
		name string
		req  OperationRequest
		want []string
	}{
		{
			name: "profile list",
			req:  OperationRequest{Operation: "profile_list"},
			want: []string{"profile", "list"},
		},
		{
			name: "profile download",
			req: OperationRequest{
				Operation:      "profile_download",
				ActivationCode: "LPA:1$smdp.example.com$MATCHING-ID",
			},
			want: []string{"profile", "download", "-a", "LPA:1$smdp.example.com$MATCHING-ID"},
		},
		{
			name: "profile enable",
			req:  OperationRequest{Operation: "profile_enable", ICCID: iccid},
			want: []string{"profile", "enable", iccid},
		},
		{
			name: "profile disable",
			req:  OperationRequest{Operation: "profile_disable", ICCID: iccid},
			want: []string{"profile", "disable", iccid},
		},
		{
			name: "profile delete",
			req:  OperationRequest{Operation: "profile_delete", ICCID: iccid},
			want: []string{"profile", "delete", iccid},
		},
		{
			name: "profile nickname",
			req:  OperationRequest{Operation: "profile_nickname", ICCID: iccid, Nickname: "Travel SIM"},
			want: []string{"profile", "nickname", iccid, "Travel SIM"},
		},
		{
			name: "notification list",
			req:  OperationRequest{Operation: "notification_list"},
			want: []string{"notification", "list"},
		},
		{
			name: "notification process",
			req:  OperationRequest{Operation: "notification_process", Sequence: "42"},
			want: []string{"notification", "process", "42"},
		},
		{
			name: "notification remove",
			req:  OperationRequest{Operation: "notification_remove", Sequence: "42"},
			want: []string{"notification", "remove", "42"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildLPACArgs(tc.req)
			if err != nil {
				t.Fatalf("BuildLPACArgs: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("args = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestBuildLPACArgsRejectsUnsafeInputs(t *testing.T) {
	const iccid = "8944110068954212291"
	bad := []OperationRequest{
		{Operation: "raw_shell"},
		{Operation: "profile", ActivationCode: ""},
		{Operation: "profile_list", ICCID: iccid},
		{Operation: "profile_list", ActivationCode: "LPA:1$x"},
		{Operation: "profile_download"},
		{Operation: "profile_download", ActivationCode: "http://attacker.example/profile"},
		{Operation: "profile_download", ActivationCode: "LPA:1$x\n-proxy"},
		{Operation: "profile_enable", ICCID: "not-a-number"},
		{Operation: "profile_enable", ICCID: strings.Repeat("9", 30)},
		{Operation: "profile_nickname", ICCID: iccid, Nickname: "-option"},
		{Operation: "notification_process", Sequence: "0"},
		{Operation: "notification_remove", Sequence: "1;rm"},
	}
	for _, req := range bad {
		if args, err := BuildLPACArgs(req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("BuildLPACArgs(%+v) = %#v, %v; want ErrInvalidRequest", req, args, err)
		}
	}
}

func TestRunOperationValidatesBeforeExecutingLPAC(t *testing.T) {
	svc := &Service{}
	_, err := svc.RunOperation(context.Background(), "", "", OperationRequest{
		Operation: "profile_list",
		ICCID:     "8944110068954212291",
	}, nil)
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("RunOperation error = %v, want ErrInvalidRequest", err)
	}
}

func TestValidateReaderAndAID(t *testing.T) {
	if _, err := validateReaderName("Reader\nEvil"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("control characters in reader name were accepted")
	}
	if _, err := validateAID("not-hex"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("non-hex AID was accepted")
	}
	if got, err := validateAID("a06573746b6d65ffff4953442d522030"); err != nil ||
		got != "A06573746B6D65FFFF4953442D522030" {
		t.Fatalf("valid AID rejected: got %q err %v", got, err)
	}
}
