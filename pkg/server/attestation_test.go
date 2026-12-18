// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/x509"
	"testing"

	"github.com/lf-edge/adam/pkg/driver/common"
	"github.com/lf-edge/adam/pkg/driver/memory"
	ax "github.com/lf-edge/adam/pkg/x509"
	"github.com/lf-edge/eve-api/go/attest"
	uuid "github.com/satori/go.uuid"
)

// TestMarkAttestedKeepsReceivedTemplate verifies that marking a device
// attested after an accepted quote keeps the PCR template stored from that
// quote. attestProcess used to write back the device options it had read
// before templateAttest stored the template, so the template of every
// accepted quote was lost and only refused quotes kept theirs.
func TestMarkAttestedKeepsReceivedTemplate(t *testing.T) {
	dm := &memory.DeviceManager{}
	if _, err := dm.Init("", common.MaxSizes{}); err != nil {
		t.Fatalf("init device manager: %v", err)
	}
	if err := dm.DeviceClear(); err != nil {
		t.Fatalf("clear devices: %v", err)
	}
	certB, _, err := ax.Generate("CN=test-device", "")
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	cert, err := x509.ParseCertificate(certB)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	u, err := uuid.NewV4()
	if err != nil {
		t.Fatalf("generate UUID: %v", err)
	}
	if err := dm.DeviceRegister(u, cert, nil, "test-serial"); err != nil {
		t.Fatalf("register device: %v", err)
	}
	// As after a nonce request, which starts a new attestation.
	if err := setDeviceOptions(dm, u, &common.DeviceOptions{Nonce: "nonce"}); err != nil {
		t.Fatalf("store device options: %v", err)
	}

	quote := &attest.ZAttestQuote{
		PcrValues: []*attest.TpmPCRValue{{Index: 8, Value: []byte{0xab, 0xcd}}},
		Versions: []*attest.AttestVersionInfo{{
			VersionType: attest.AttestVersionType_ATTEST_VERSION_TYPE_EVE,
			Version:     "1.2.3-kvm-amd64",
		}},
	}
	resp := &attest.ZAttestQuoteResp{
		Response: attest.ZAttestResponseCode_Z_ATTEST_RESPONSE_CODE_SUCCESS,
	}
	if err := templateAttest(dm, u, quote, resp); err != nil {
		t.Fatalf("templateAttest: %v", err)
	}
	markAttested(dm, u)

	got, err := getDeviceOptions(dm, u)
	if err != nil {
		t.Fatalf("get device options: %v", err)
	}
	if !got.Attested {
		t.Error("device not marked attested")
	}
	if got.ReceivedPCRTemplate == nil {
		t.Fatal("received PCR template lost when marking the device attested")
	}
	if got.ReceivedPCRTemplate.EveVersion != "1.2.3-kvm-amd64" {
		t.Errorf("EVE version: got %q", got.ReceivedPCRTemplate.EveVersion)
	}
	if n := len(got.ReceivedPCRTemplate.PCRValues); n != 1 ||
		got.ReceivedPCRTemplate.PCRValues[0].Value != "abcd" {
		t.Errorf("PCR values: got %+v", got.ReceivedPCRTemplate.PCRValues)
	}
}
