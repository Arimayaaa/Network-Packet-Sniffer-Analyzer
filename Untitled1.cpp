#define HAVE_REMOTE
#include <pcap.h>
#include <iostream>
#include <winsock2.h>
#include <vector>

#pragma comment(lib, "ws2_32.lib") // Linker ayarýný kod içinden de destekler

using namespace std;

// Ethernet baþlýðý
struct ethheader {
    u_char dest[6];
    u_char src[6];
    u_short type;
};

// IP baþlýðý
struct ipheader {
    unsigned char iph_ihl:4, iph_ver:4;
    unsigned char iph_tos;
    unsigned short iph_len;
    unsigned short iph_ident;
    unsigned short iph_flag:3, iph_offset:13;
    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

// TCP baþlýðý
struct tcpheader {
    unsigned short source;
    unsigned short dest;
    unsigned int seq;
    unsigned int ack;
    unsigned char offset_reserved;
    unsigned char flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urgent;
};

// Protokol Kontrolleri
bool isDNS(unsigned short port) { return port == 53; }
bool isHTTP(unsigned short port) { return port == 80; }
bool isFTP(unsigned short port) { return port == 21; }

// Risk Tespiti
void detectRisk(const u_char* payload, int size) {
    string data((char*)payload, size);

    if (data.find("password") != string::npos || data.find("sifre") != string::npos) {
        cout << "\n[!!! RISK !!!] Acik metin sifre tespit edildi!\n";
    }

    if (data.find("HTTP") != string::npos) {
        cout << "[UYARI] Sifrelenmemis HTTP trafigi.\n";
    }
}

// Paket Ýþleyici (Callback)
void packetHandler(u_char* args, const struct pcap_pkthdr* header, const u_char* packet) {
    struct ethheader* eth = (struct ethheader*)packet;

    if (ntohs(eth->type) != 0x0800) return; // Sadece IP paketleri

    struct ipheader* ip = (struct ipheader*)(packet + sizeof(struct ethheader));

    if (ip->iph_protocol == IPPROTO_TCP) {
        int ip_header_len = ip->iph_ihl * 4;
        struct tcpheader* tcp = (struct tcpheader*)(packet + sizeof(struct ethheader) + ip_header_len);

        unsigned short src_port = ntohs(tcp->source);
        unsigned short dst_port = ntohs(tcp->dest);

        cout << "\n------------------------------------------";
        cout << "\nKaynak IP: " << inet_ntoa(ip->iph_sourceip) << " Port: " << src_port;
        cout << "\nHedef IP : " << inet_ntoa(ip->iph_destip) << " Port: " << dst_port;

        // Protokol tespiti
        if (isHTTP(src_port) || isHTTP(dst_port)) cout << "\nProtokol : HTTP";
        else if (isFTP(src_port) || isFTP(dst_port)) cout << "\nProtokol : FTP";
        else if (isDNS(src_port) || isDNS(dst_port)) cout << "\nProtokol : DNS";
        else cout << "\nProtokol : DIGER (TCP)";

        // Veri (Payload) analizi
        int tcp_header_len = ((tcp->offset_reserved >> 4) & 0xF) * 4;
        const u_char* payload = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;
        int payload_size = header->len - (sizeof(struct ethheader) + ip_header_len + tcp_header_len);

        if (payload_size > 0) {
            detectRisk(payload, payload_size);
        }
    }
}

int main() {
    // 1. Windows Socket (Winsock) Baslatma
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        cerr << "Winsock baslatilamadi!" << endl;
        return 1;
    }

    pcap_if_t *alldevs, *device;
    char errbuf[PCAP_ERRBUF_SIZE];

    // 2. Ag Cihazlarini Bul
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        cerr << "Cihaz bulma hatasi: " << errbuf << endl;
        return 1;
    }

    // 3. Cihazlari Listele
    int i = 0;
    cout << "--- Mevcut Ag Kartlari ---\n";
    for (device = alldevs; device; device = device->next) {
        cout << ++i << ". " << (device->description ? device->description : device->name) << endl;
    }

    if (i == 0) {
        cout << "\nHic ag karti bulunamadi. Npcap'in yuklu oldugundan emin olun.\n";
        return 1;
    }

    cout << "\nDinlemek istediginiz kartin numarasini girin (1-" << i << "): ";
    int choice;
    cin >> choice;

    // Secilen cihaza git
    device = alldevs;
    for (int j = 0; j < choice - 1; j++) device = device->next;

    // 4. Cihazi Ac
    pcap_t* handle = pcap_open_live(device->name, 65536, 1, 1000, errbuf);
    if (handle == NULL) {
        cerr << "\nCihaz acilamadi: " << errbuf << endl;
        pcap_freealldevs(alldevs);
        return 1;
    }

    cout << "\n[OK] " << device->description << " uzerinde dinleme basladi...\n";

    // 5. Paket Yakalama Dongusu (0 = Sonsuza kadar)
    pcap_loop(handle, 0, packetHandler, NULL);

    pcap_close(handle);
    pcap_freealldevs(alldevs);
    WSACleanup();
    return 0;
}
