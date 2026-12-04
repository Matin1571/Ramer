//go:build linux

package netlink

import "github.com/vishvananda/netlink"

type (
	Addr                = netlink.Addr
	ConntrackFilter     = netlink.ConntrackFilter
	ConntrackFilterType = netlink.ConntrackFilterType
	ConntrackTableType  = netlink.ConntrackTableType
	InetFamily          = netlink.InetFamily
	Link                = netlink.Link
	Route               = netlink.Route
)

const (
	FAMILY_V6          = netlink.FAMILY_V6
	ConntrackTable     = netlink.ConntrackTable
	ConntrackOrigSrcIP = netlink.ConntrackOrigSrcIP
)

func ParseAddr(s string) (*Addr, error) {
	return netlink.ParseAddr(s)
}

func AddrAdd(link Link, addr *Addr) error {
	return netlink.AddrAdd(link, addr)
}

func LinkByName(name string) (Link, error) {
	return netlink.LinkByName(name)
}

func LinkSetMTU(link Link, mtu int) error {
	return netlink.LinkSetMTU(link, mtu)
}

func LinkSetUp(link Link) error {
	return netlink.LinkSetUp(link)
}

func RouteReplace(route *Route) error {
	return netlink.RouteReplace(route)
}

func ConntrackDeleteFilter(table ConntrackTableType, family InetFamily, filter *ConntrackFilter) (uint, error) {
	return netlink.ConntrackDeleteFilter(table, family, filter)
}
