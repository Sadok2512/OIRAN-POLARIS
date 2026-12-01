/* SPDX-License-Identifier: GPL-2.0 */
/*
 * POLARIS X4a (chantier X, ordre #10 7316872544 §3) — classification d'une
 * trame pour le programme XDP N3 : le GTP-U (UDP, port 2152 en source ou en
 * destination) est à rediriger vers la socket AF_XDP de sa file ; tout le
 * reste passe (XDP_PASS), le plan de contrôle compris.
 *
 * Fonction pure, sans assistant eBPF : compilée telle quelle dans le
 * programme XDP (xdp_n3.bpf.c) et dans le test hôte (test_classify.c).
 * Chaque lecture est précédée de sa borne (exigence du vérificateur, et
 * garde contre toute lecture hors de la trame).
 *
 * Pris en charge : Ethernet, une étiquette VLAN (802.1Q ou 802.1ad), IPv4
 * (options comprises), IPv6 sans en-tête d'extension. Passent sans être
 * comptés comme N3 : les fragments IPv4 non initiaux, l'IPv6 à en-têtes
 * d'extension, les doubles étiquettes VLAN (déclaré).
 *
 * Le programme ne s'attache QU'À une interface miroir (port de TAP, packet
 * broker, ou veth alimentée par `tc mirred`) : une redirection vers AF_XDP
 * consomme la trame, qui ne serait plus transmise sur une interface en
 * ligne (CLAUDE1 P1, 7316731280).
 */
#ifndef XDP_N3_CLASSIFY_H
#define XDP_N3_CLASSIFY_H

#define XDP_N3_PASS 0
#define XDP_N3_REDIRECT 1

#define XDP_N3_GTPU_PORT 2152
#define XDP_N3_ETH_HLEN 14
#define XDP_N3_VLAN_HLEN 4
#define XDP_N3_IPV4_MIN_HLEN 20
#define XDP_N3_IPV6_HLEN 40
#define XDP_N3_UDP_HLEN 8
#define XDP_N3_IPPROTO_UDP 17

static inline unsigned int xdp_n3_be16(const unsigned char *at)
{
	return ((unsigned int)at[0] << 8) | (unsigned int)at[1];
}

static inline int xdp_n3_classify(const unsigned char *data, const unsigned char *data_end)
{
	const unsigned char *l3;
	const unsigned char *l4;
	unsigned int ether_type;
	unsigned int ihl;

	if (data + XDP_N3_ETH_HLEN > data_end)
		return XDP_N3_PASS;
	ether_type = xdp_n3_be16(data + 12);
	l3 = data + XDP_N3_ETH_HLEN;
	if (ether_type == 0x8100 || ether_type == 0x88a8) {
		if (l3 + XDP_N3_VLAN_HLEN > data_end)
			return XDP_N3_PASS;
		ether_type = xdp_n3_be16(l3 + 2);
		l3 += XDP_N3_VLAN_HLEN;
	}
	if (ether_type == 0x0800) {
		if (l3 + XDP_N3_IPV4_MIN_HLEN > data_end)
			return XDP_N3_PASS;
		if ((l3[0] >> 4) != 4)
			return XDP_N3_PASS;
		ihl = (unsigned int)(l3[0] & 0x0f) * 4;
		if (ihl < XDP_N3_IPV4_MIN_HLEN)
			return XDP_N3_PASS;
		if (l3[9] != XDP_N3_IPPROTO_UDP)
			return XDP_N3_PASS;
		/* Fragment non initial : pas d'en-tête UDP. */
		if ((((unsigned int)(l3[6] & 0x1f)) << 8 | l3[7]) != 0)
			return XDP_N3_PASS;
		l4 = l3 + ihl;
	} else if (ether_type == 0x86dd) {
		if (l3 + XDP_N3_IPV6_HLEN > data_end)
			return XDP_N3_PASS;
		if ((l3[0] >> 4) != 6)
			return XDP_N3_PASS;
		if (l3[6] != XDP_N3_IPPROTO_UDP)
			return XDP_N3_PASS;
		l4 = l3 + XDP_N3_IPV6_HLEN;
	} else {
		return XDP_N3_PASS;
	}
	if (l4 + XDP_N3_UDP_HLEN > data_end)
		return XDP_N3_PASS;
	if (xdp_n3_be16(l4) == XDP_N3_GTPU_PORT || xdp_n3_be16(l4 + 2) == XDP_N3_GTPU_PORT)
		return XDP_N3_REDIRECT;
	return XDP_N3_PASS;
}

#endif
