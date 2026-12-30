package device

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/netstack"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/amneziawg"
)

func TestNewNetstackDevice(t *testing.T) {
	privateKey, _ := wgtypes.GeneratePrivateKey()
	wgAddress, _ := wgaddr.ParseWGAddress("1.2.3.4/24")

	relayBind := bind.NewRelayBindJS()
	nsTun := NewNetstackDevice("wtx", wgAddress, 1234, privateKey.String(), 1500, relayBind, "127.0.0.1:0", nil)

	cfgr, err := nsTun.Create()
	if err != nil {
		t.Fatalf("failed to create netstack device: %v", err)
	}
	if cfgr == nil {
		t.Fatal("expected non-nil configurer")
	}
	require.NoError(t, nsTun.Close())
}

func TestNetstackConfigFailureReleasesProxy(t *testing.T) {
	t.Setenv(netstack.EnvSkipProxy, "false")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	address, err := wgaddr.ParseWGAddress("100.64.0.1/24")
	require.NoError(t, err)
	cfg := amneziawg.AmneziaConfig{I1: "<"}
	dev := NewNetstackDevice("test", address, 0, key.String(), 1500, bind.NewRelayBindJS(), addr, cfg)
	_, err = dev.Create()
	require.ErrorContains(t, err, "set amneziawg config")

	retry, err := net.Listen("tcp", addr)
	require.NoError(t, err, "a retry should be able to bind the SOCKS port")
	require.NoError(t, retry.Close())
}
