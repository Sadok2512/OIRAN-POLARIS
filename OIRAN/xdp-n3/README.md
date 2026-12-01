# POLARIS xdp-n3 — programme XDP de la voie N3 en ligne (chantier X)

Lot X4a (ordre #10 7316872544 §3). Le programme `bpf/xdp_n3.bpf.c` redirige
le **GTP-U** (UDP, port 2152 en source ou en destination) vers la socket
AF_XDP de sa file de réception (carte `xsks`, remplie par le chargeur du lot
X4b) et laisse **tout le reste** suivre le noyau (`XDP_PASS`) : le plan de
contrôle (N2, N4, SBI) reste capturé par dumpcap comme aujourd'hui.

## Règle d'attachement

**Uniquement sur une interface miroir** : port de TAP, *packet broker*, ou
veth de monitoring alimentée par `tc … action mirred egress mirror` dans un
netns privé. Une redirection vers AF_XDP **consomme** la trame : sur une
interface en ligne (pont ou veth entre gNB et UPF), le plan usager serait
coupé (CLAUDE1 P1, 7316731280). Sur un pont Linux, le crochet XDP ne voit
d'ailleurs pas le trafic commuté entre deux ports (P2). Attacher quoi que ce
soit à une interface du lab (`br-oiran-n3`) est un geste lab soumis à
l'accord de Sadok.

## Fichiers

| Fichier | Rôle |
|---|---|
| `bpf/xdp_n3_classify.h` | classification pure (Ethernet, une étiquette VLAN, IPv4 avec options, IPv6 sans extension), chaque lecture bornée |
| `bpf/xdp_n3.bpf.c` | programme XDP : redirection GTP-U (`bpf_redirect_map(xsks, rx_queue_index, XDP_PASS)`), compteurs `n3_stats` |
| `bpf/test_classify.c`, `bpf/test-classify.sh` | test hôte sans privilège, tampons de taille exacte sous ASan/UBSan |
| `bpf/prog-test-run.sh` | banc root : `BPF_PROG_TEST_RUN` par `bpftool`, programme chargé et épinglé **sans attachement**, puis retiré |

Hors workspace Cargo : `Cargo.lock` d'OIRAN n'est pas touché. Le chargeur
Rust (socket XSK, inscription dans `xsks`, refus hors miroir) est le lot X4b.
