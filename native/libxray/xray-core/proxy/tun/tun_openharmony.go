//go:build openharmony

package tun

import (
	"context"
	"net"
	"strconv"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"golang.org/x/sys/unix"
)

// OpenHarmonyTun is an object that handles the tun file descriptor handed over
// by VpnExtensionAbility. The descriptor stays with the application, Close ends
// the reading of a duplicate.
type OpenHarmonyTun struct {
	*fdTun
	options *Config
}

// OpenHarmonyTun implements Tun
var _ Tun = (*OpenHarmonyTun)(nil)

// NewTun builds new tun interface handler
func NewTun(options *Config) (Tun, error) {
	fd, err := strconv.Atoi(platform.NewEnvFlag(platform.TunFdKey).GetValue(func() string { return "0" }))
	errors.LogInfo(context.Background(), "read OpenHarmony Tun Fd ", fd, err)

	err = unix.SetNonblock(fd, true)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	// the descriptor stays with the application, Close ends the reading of a duplicate
	fd, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}

	return &OpenHarmonyTun{
		fdTun:   newFdTun(fd, vnetHeaderSize(fd)),
		options: options,
	}, nil
}

func (t *OpenHarmonyTun) Start() error {
	return nil
}

func (t *OpenHarmonyTun) Close() error {
	return t.closeFile()
}

func (t *OpenHarmonyTun) Name() (string, error) {
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return "", err
	}
	if err = unix.IoctlIfreq(t.fd, unix.TUNGETIFF, ifr); err != nil {
		return "", err
	}
	return ifr.Name(), nil
}

func (t *OpenHarmonyTun) Index() (int, error) {
	name, err := t.Name()
	if err != nil {
		return 0, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return iface.Index, nil
}

func setinterface(network, address string, fd uintptr, iface *net.Interface) error {
	return unix.BindToDevice(int(fd), iface.Name)
}

func findOutboundInterface(tunIndex int, fixedName string) (*net.Interface, error) {
	if fixedName == "" {
		return nil, errors.New("automatic outbound interface selection is not supported on this platform")
	}
	iface, err := net.InterfaceByName(fixedName)
	if err != nil {
		return nil, err
	}
	if iface.Index == tunIndex {
		return nil, errors.New("outbound interface cannot be the TUN interface")
	}
	return iface, nil
}

// vnetHeaderSize reports the size of the virtio_net_hdr of the packets of fd, zero if it has none.
// With it the kernel hands over TCP segments as large as they are (GRO) and takes such segments
// back (GSO), and completes their checksums: without it every MTU-sized packet is a read, a
// checksum in Go and a write, and the stack keeps its window at a quarter of what it could be.
// The flag is set when the tun is created, so this only takes what VpnExtensionAbility made;
// TUNSETOFFLOAD then turns the offloads on for it. Anything refused leaves the plain packets.
func vnetHeaderSize(fd int) int {
	ifr, err := unix.NewIfreq("")
	if err != nil || unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr) != nil {
		return 0
	}
	if ifr.Uint16()&unix.IFF_VNET_HDR == 0 {
		errors.LogInfo(context.Background(), "[tun] no virtio_net_hdr, packets stay MTU-sized")
		return 0
	}
	size, err := unix.IoctlGetInt(fd, unix.TUNGETVNETHDRSZ)
	if err != nil || size < vnetSize || size > packetRoom {
		return 0
	}
	if unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6) != nil {
		return 0
	}
	errors.LogInfo(context.Background(), "[tun] virtio_net_hdr of ", size, " bytes, GSO/GRO on")
	return size
}
