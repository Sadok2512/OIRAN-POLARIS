// SPDX-License-Identifier: GPL-2.0
// POLARIS X4a — test hôte de xdp_n3_classify : chaque trame est copiée dans
// un tampon de taille EXACTE (ASan signale toute lecture au-delà).
// Lancé par test-classify.sh ; sortie 0 si tout passe.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xdp_n3_classify.h"

static int failures;
/* `--dump DIR` : chaque trame nommée est aussi écrite dans DIR sous
 * `<nom>.<verdict attendu>.bin`, pour le banc prog-test-run.sh. */
static const char *dump_dir;

static void dump(const char *name, const unsigned char *frame, size_t length, int wanted)
{
	char path[512];
	FILE *file;

	if (!dump_dir)
		return;
	snprintf(path, sizeof(path), "%s/%s.%d.bin", dump_dir, name, wanted);
	file = fopen(path, "wb");
	if (!file || fwrite(frame, 1, length, file) != length || fclose(file) != 0) {
		perror(path);
		exit(2);
	}
}

static int classify_exact(const unsigned char *frame, size_t length)
{
	unsigned char *copy = malloc(length ? length : 1);
	int verdict;

	if (!copy) {
		perror("malloc");
		exit(2);
	}
	memcpy(copy, frame, length);
	verdict = xdp_n3_classify(copy, copy + length);
	free(copy);
	return verdict;
}

static void expect(const char *name, const unsigned char *frame, size_t length, int wanted)
{
	int verdict = classify_exact(frame, length);

	if (length)
		dump(name, frame, length, wanted);
	if (verdict != wanted) {
		fprintf(stderr, "FAIL %s: verdict %d, attendu %d\n", name, verdict, wanted);
		failures++;
	} else {
		printf("ok %s\n", name);
	}
}

/* Toutes les troncatures d'une trame : jamais de redirection, jamais de
 * lecture hors du tampon. */
static void expect_truncations_pass(const char *name, const unsigned char *frame, size_t length)
{
	size_t cut;

	for (cut = 0; cut < length; cut++) {
		/* Une troncature dans la charge utile garde l'en-tête UDP entier :
		 * elle reste du GTP-U. Seules les coupes avant la fin d'UDP passent. */
		if (classify_exact(frame, cut) == XDP_N3_REDIRECT && cut < length - 12) {
			fprintf(stderr, "FAIL %s: troncature %zu redirigée\n", name, cut);
			failures++;
			return;
		}
	}
	printf("ok %s (%zu troncatures)\n", name, length);
}

static size_t ethernet(unsigned char *frame, unsigned int ether_type)
{
	memset(frame, 0, 12);
	frame[12] = (unsigned char)(ether_type >> 8);
	frame[13] = (unsigned char)ether_type;
	return 14;
}

static size_t ipv4(unsigned char *at, unsigned int protocol, unsigned int options_words,
		   unsigned int fragment_offset)
{
	size_t length = 20 + 4 * options_words;

	memset(at, 0, length);
	at[0] = (unsigned char)(0x40 | (5 + options_words));
	at[6] = (unsigned char)((fragment_offset >> 8) & 0x1f);
	at[7] = (unsigned char)fragment_offset;
	at[8] = 64;
	at[9] = (unsigned char)protocol;
	return length;
}

static size_t ipv6(unsigned char *at, unsigned int next_header)
{
	memset(at, 0, 40);
	at[0] = 0x60;
	at[6] = (unsigned char)next_header;
	at[7] = 64;
	return 40;
}

static size_t l4_ports(unsigned char *at, unsigned int source, unsigned int destination)
{
	memset(at, 0, 8);
	at[0] = (unsigned char)(source >> 8);
	at[1] = (unsigned char)source;
	at[2] = (unsigned char)(destination >> 8);
	at[3] = (unsigned char)destination;
	return 8;
}

static size_t gtpu_payload(unsigned char *at)
{
	/* En-tête GTP-U v1 (G-PDU, TEID 0x1234) puis 4 octets. */
	static const unsigned char gtpu[12] = {0x30, 0xff, 0x00, 0x04, 0x00, 0x00,
					       0x12, 0x34, 0xde, 0xad, 0xbe, 0xef};

	memcpy(at, gtpu, sizeof(gtpu));
	return sizeof(gtpu);
}

int main(int argc, char **argv)
{
	unsigned char frame[256];
	size_t n;

	if (argc == 3 && strcmp(argv[1], "--dump") == 0)
		dump_dir = argv[2];

	/* GTP-U IPv4, port de destination 2152 (montant). */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 0, 0);
	n += l4_ports(frame + n, 40000, 2152);
	n += gtpu_payload(frame + n);
	expect("gtpu-ipv4-dst-2152", frame, n, XDP_N3_REDIRECT);
	expect_truncations_pass("gtpu-ipv4-truncated", frame, n);

	/* GTP-U IPv4, port source 2152 (descendant). */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 0, 0);
	n += l4_ports(frame + n, 2152, 40000);
	n += gtpu_payload(frame + n);
	expect("gtpu-ipv4-src-2152", frame, n, XDP_N3_REDIRECT);

	/* GTP-U IPv4 avec options (IHL 7). */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 2, 0);
	n += l4_ports(frame + n, 2152, 2152);
	n += gtpu_payload(frame + n);
	expect("gtpu-ipv4-options", frame, n, XDP_N3_REDIRECT);

	/* GTP-U derrière une étiquette 802.1Q. */
	n = ethernet(frame, 0x8100);
	frame[n] = 0x00;
	frame[n + 1] = 0x64;
	frame[n + 2] = 0x08;
	frame[n + 3] = 0x00;
	n += 4;
	n += ipv4(frame + n, 17, 0, 0);
	n += l4_ports(frame + n, 40000, 2152);
	n += gtpu_payload(frame + n);
	expect("gtpu-vlan-ipv4", frame, n, XDP_N3_REDIRECT);
	expect_truncations_pass("gtpu-vlan-truncated", frame, n);

	/* GTP-U IPv6. */
	n = ethernet(frame, 0x86dd);
	n += ipv6(frame + n, 17);
	n += l4_ports(frame + n, 40000, 2152);
	n += gtpu_payload(frame + n);
	expect("gtpu-ipv6", frame, n, XDP_N3_REDIRECT);
	expect_truncations_pass("gtpu-ipv6-truncated", frame, n);

	/* Plan de contrôle : passe. */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 132, 0, 0); /* SCTP (NGAP, N2) */
	n += l4_ports(frame + n, 38412, 38412);
	expect("ngap-sctp", frame, n, XDP_N3_PASS);

	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 0, 0); /* PFCP (N4) */
	n += l4_ports(frame + n, 8805, 8805);
	expect("pfcp-udp-8805", frame, n, XDP_N3_PASS);

	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 6, 0, 0); /* SBI HTTP/2 sur TCP */
	n += l4_ports(frame + n, 40000, 7777);
	n += 12;
	expect("sbi-tcp-7777", frame, n, XDP_N3_PASS);

	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 6, 0, 0); /* TCP vers le port 2152 : pas UDP */
	n += l4_ports(frame + n, 40000, 2152);
	n += 12;
	expect("tcp-2152", frame, n, XDP_N3_PASS);

	/* Fragment IPv4 non initial d'un GTP-U : passe (déclaré). */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 0, 185);
	n += l4_ports(frame + n, 40000, 2152);
	expect("ipv4-non-first-fragment", frame, n, XDP_N3_PASS);

	/* IHL invalide (< 5 mots). */
	n = ethernet(frame, 0x0800);
	n += ipv4(frame + n, 17, 0, 0);
	frame[14] = 0x44;
	n += l4_ports(frame + n, 40000, 2152);
	expect("ipv4-bad-ihl", frame, n, XDP_N3_PASS);

	/* IPv6 avec en-tête d'extension (hop-by-hop) : passe (déclaré). */
	n = ethernet(frame, 0x86dd);
	n += ipv6(frame + n, 0);
	n += l4_ports(frame + n, 40000, 2152);
	expect("ipv6-extension-header", frame, n, XDP_N3_PASS);

	/* ARP. */
	n = ethernet(frame, 0x0806);
	memset(frame + n, 0, 28);
	n += 28;
	expect("arp", frame, n, XDP_N3_PASS);

	/* Trame vide. */
	expect("empty", frame, 0, XDP_N3_PASS);

	if (failures) {
		fprintf(stderr, "%d échec(s)\n", failures);
		return 1;
	}
	printf("PASS xdp_n3_classify\n");
	return 0;
}
