#include <stdio.h>
#include <stdint.h>
#include <pcap.h>
#include <arpa/inet.h>

#define ETHER_ADDR_LEN 6
#define ETHER_TYPE_IP 0x0800
#define IP_PROTO_TCP 6

// Ethernet Header
struct ethernet_header {
    uint8_t dst_mac[ETHER_ADDR_LEN];
    uint8_t src_mac[ETHER_ADDR_LEN];
    uint16_t ether_type;
};

// IPv4 Header
struct ipv4_header {
    uint8_t version_header_len;
    uint8_t service_type;
    uint16_t total_len;
    uint16_t packet_id;
    uint16_t fragment_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
};

// TCP Header
struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t sequence_num;
    uint32_t ack_num;
    uint8_t header_len;
    uint8_t flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_pointer;
};

void print_mac(uint8_t *mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_payload(const u_char *payload, int len)
{
    int i;
    int print_len = len;

    // Payload는 최대 20바이트만 출력
    if (print_len > 20) {
        print_len = 20;
    }

    for (i = 0; i < print_len; i++) {
        printf("%02x ", payload[i]);
    }
}

void usage()
{
    printf("usage: pcap-test <interface>\n");
}

int main(int argc, char *argv[])
{
    char *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct pcap_pkthdr *header;
    const u_char *packet;
    int res;

    // 실행 인자 확인
    if (argc != 2) {
        usage();
        return 1;
    }

    dev = argv[1];

    // 네트워크 인터페이스 열기
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        printf("pcap_open_live(%s) error: %s\n", dev, errbuf);
        return 1;
    }

    // 패킷을 계속 캡처
    while (1) {
        struct ethernet_header *eth;
        struct ipv4_header *ip;
        struct tcp_header *tcp;

        int eth_len = 14;
        int ip_len;
        int tcp_len;
        int total_len;
        int payload_len;
        int packet_header_len;

        const u_char *payload;

        // 패킷 하나 읽기
        res = pcap_next_ex(handle, &header, &packet);
        // timeout
        if (res == 0) {
            continue;
        }
        // 에러 발생
        if (res == -1) {
            break;
        }

        // Ethernet Header를 읽을 수 있는지 확인
        if (header->caplen < eth_len) {
            continue;
        }

        // Ethernet Header 해석
        eth = (struct ethernet_header *)packet;

        // IPv4 패킷만 처리
        if (ntohs(eth->ether_type) != ETHER_TYPE_IP) {
            continue;
        }

        // IP Header를 읽을 수 있는지 확인
        if (header->caplen < eth_len + 20) {
            continue;
        }

        // IP Header 해석
        ip = (struct ipv4_header *)(packet + eth_len);

        // TCP 패킷만 처리
        if (ip->protocol != IP_PROTO_TCP) {
            continue;
        }

        // 실제 IP Header 길이 계산
        ip_len = (ip->version_header_len & 0x0f) * 4;

        if (ip_len < 20) {
            continue;
        }

        // TCP Header를 읽을 수 있는지 확인
        if (header->caplen < eth_len + ip_len + 20) {
            continue;
        }

        // TCP Header 해석
        tcp = (struct tcp_header *)(packet + eth_len + ip_len);

        // 실제 TCP Header 길이 계산
        tcp_len = ((tcp->header_len & 0xf0) >> 4) * 4;

        if (tcp_len < 20) {
            continue;
        }

        // Payload 길이와 시작 위치 계산
        total_len = ntohs(ip->total_len);
        payload_len = total_len - ip_len - tcp_len;
        packet_header_len = eth_len + ip_len + tcp_len;

        if (payload_len < 0) {
            continue;
        }

        // Payload가 패킷 범위를 벗어나지 않도록 확인
        if (header->caplen < packet_header_len + payload_len) {
            payload_len = header->caplen - packet_header_len;
        }

        // Payload 시작 위치
        payload = packet + packet_header_len;

        // 결과 출력
        printf("========================================\n");

        printf("Dst MAC: ");
        print_mac(eth->dst_mac);
        printf("\n");

        printf("Src MAC: ");
        print_mac(eth->src_mac);
        printf("\n");

        printf("Src IP: %s\n", inet_ntoa(*(struct in_addr *)&ip->src_ip));
        printf("Dst IP: %s\n", inet_ntoa(*(struct in_addr *)&ip->dst_ip));

        printf("Src Port: %u\n", ntohs(tcp->src_port));
        printf("Dst Port: %u\n", ntohs(tcp->dst_port));

        printf("Payload(%d bytes): ", payload_len);
        print_payload(payload, payload_len);
        printf("\n");
    }

    pcap_close(handle);

    return 0;
}
