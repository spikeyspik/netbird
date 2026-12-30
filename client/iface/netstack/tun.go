package netstack

import (
	"net/netip"
	"os"
	"strconv"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

const EnvSkipProxy = "NB_NETSTACK_SKIP_PROXY"

type NetStackTun struct { //nolint:revive
	addresses     []netip.Addr
	dnsAddress    netip.Addr
	mtu           int
	listenAddress string

	wgbackend.TUN
	proxy *Proxy
}

func NewNetStackTun(listenAddress string, addresses []netip.Addr, dnsAddress netip.Addr, mtu int) *NetStackTun {
	return &NetStackTun{
		addresses:     addresses,
		dnsAddress:    dnsAddress,
		mtu:           mtu,
		listenAddress: listenAddress,
	}
}

func (t *NetStackTun) Create() (wgbackend.TUN, *wgbackend.NetstackNet, error) {
	nsTunDev, tunNet, err := wgbackend.CreateNetTUN(
		t.addresses,
		[]netip.Addr{t.dnsAddress},
		t.mtu)
	if err != nil {
		return nil, nil, err
	}
	t.TUN = nsTunDev

	var skipProxy bool
	if val := os.Getenv(EnvSkipProxy); val != "" {
		skipProxy, err = strconv.ParseBool(val)
		if err != nil {
			log.Errorf("failed to parse %s: %s", EnvSkipProxy, err)
		}
	}
	if skipProxy {
		return nsTunDev, tunNet, nil
	}

	dialer := NewNSDialer(tunNet)
	t.proxy, err = NewSocks5(dialer)
	if err != nil {
		_ = t.TUN.Close()
		return nil, nil, err
	}

	proxy, addr := t.proxy, t.listenAddress
	go func() {
		if err := proxy.ListenAndServe(addr); err != nil {
			log.Errorf("error in socks5 proxy serving: %s", err)
		}
	}()

	// The device owns the returned TUN and closes it on setup failure or shutdown.
	return t, tunNet, nil
}

func (t *NetStackTun) Close() error {
	var err error
	if t.proxy != nil {
		pErr := t.proxy.Close()
		if pErr != nil {
			log.Errorf("failed to close socks5 proxy: %s", pErr)
			err = pErr
		}
	}

	if t.TUN != nil {
		dErr := t.TUN.Close()
		if dErr != nil {
			log.Errorf("failed to close netstack tun device: %s", dErr)
			err = dErr
		}
	}

	return err
}
