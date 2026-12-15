//go:build wasip1

package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"ducat/internal/mainnetoracle"
	"ducat/shared"
	valuespb "github.com/smartcontractkit/chainlink-protos/cre/go/values/pb"
	"github.com/smartcontractkit/cre-sdk-go/capabilities/blockchain/evm"
	"github.com/smartcontractkit/cre-sdk-go/capabilities/networking/http"
	"github.com/smartcontractkit/cre-sdk-go/cre"
	"google.golang.org/protobuf/types/known/durationpb"
)

type chain struct{ runtime cre.TeeRuntime }

func (c chain) Header() (uint64, int64, error) {
	r, err := (&evm.Client{ChainSelector: mainnetoracle.ChainSelector}).HeaderByNumber(c.runtime.UsingTheDons(), &evm.HeaderByNumberRequest{BlockNumber: valuespb.NewBigIntFromInt(big.NewInt(-2))}).Await()
	if err != nil || r == nil || r.Header == nil || r.Header.BlockNumber == nil {
		return 0, 0, fmt.Errorf("chain header unavailable")
	}
	n := r.Header.BlockNumber
	b := new(big.Int).SetBytes(n.AbsVal)
	if n.Sign <= 0 || !b.IsUint64() || r.Header.Timestamp > math.MaxInt64 {
		return 0, 0, fmt.Errorf("invalid chain header")
	}
	return b.Uint64(), int64(r.Header.Timestamp), nil
}
func (c chain) Call(block uint64, address [20]byte, data []byte) ([]byte, error) {
	r, err := (&evm.Client{ChainSelector: mainnetoracle.ChainSelector}).CallContract(c.runtime.UsingTheDons(), &evm.CallContractRequest{BlockNumber: valuespb.NewBigIntFromInt(new(big.Int).SetUint64(block)), Call: &evm.CallMsg{To: address[:], Data: data}}).Await()
	if err != nil || r == nil {
		return nil, fmt.Errorf("public chain call unavailable")
	}
	return r.Data, nil
}

type relay struct {
	runtime cre.TeeRuntime
	url     string
	calls   int
}

func (r *relay) request(path string, body []byte, headers map[string]string, out any) error {
	if r.calls >= 15 {
		return fmt.Errorf("CRE HTTP budget exhausted")
	}
	r.calls++
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Content-Type"] = "application/json"
	response, err := (&http.Client{}).SendRequestInTee(r.runtime, &http.Request{Url: strings.TrimRight(r.url, "/") + path, Method: "POST", Headers: headers, Body: body, Timeout: durationpb.New(10 * time.Second)}).Await()
	if err != nil || response == nil {
		return fmt.Errorf("confidential relay request failed")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || len(response.Body) > 4<<20 {
		return fmt.Errorf("relay returned invalid status or response size")
	}
	if err = json.Unmarshal(response.Body, out); err != nil {
		return fmt.Errorf("invalid relay response")
	}
	return nil
}
func (r *relay) Query(filter map[string]any) ([]shared.NostrEvent, error) {
	body, err := json.Marshal(filter)
	if err != nil {
		return nil, err
	}
	var events []shared.NostrEvent
	err = r.request("/api/query", body, nil, &events)
	return events, err
}
func (r *relay) Publish(events []shared.NostrEvent) error {
	body, err := json.Marshal(events)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if _, err = w.Write(body); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	var reply struct {
		Success   bool `json:"success"`
		Published int  `json:"published"`
		Failed    int  `json:"failed"`
	}
	err = r.request("/api/quotes/batch", b.Bytes(), map[string]string{"Content-Encoding": "gzip", "X-Uncompressed-Body-Bytes": fmt.Sprint(len(body))}, &reply)
	if err != nil {
		return err
	}
	if !reply.Success || reply.Failed != 0 || reply.Published != len(events) {
		return fmt.Errorf("relay did not acknowledge complete publication")
	}
	return nil
}
