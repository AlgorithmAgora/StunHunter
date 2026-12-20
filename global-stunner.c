// General Libs
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <winsock2.h>
#include <ws2tcpip.h>

// Port
#define HAVE_REMOTE

// Protocol tracking header
#include "pcap.h"

// General defines
#define STUN_MAGIC_COOKIE 0x2112A442
#define ATTR_XOR_PEER_ADDRESS 0x0012
#define LOG_FILENAME "stun_ips.txt"

// Configs
#define MAX_TRACKED_IPS 2048
char tracked_ips[MAX_TRACKED_IPS][64];
int tracked_ips_count = 0;

#define MAX_GEO_CACHE 512
struct {
    char ip[64];
    char location[256];
} geo_cache[MAX_GEO_CACHE];
int geo_cache_count = 0;

int is_duplicate_ip(const char* ip_str) {
    for (int i = 0; i < tracked_ips_count; i++)
        if (strcmp(tracked_ips[i], ip_str) == 0) return 1;
    if (tracked_ips_count < MAX_TRACKED_IPS) {
        strncpy(tracked_ips[tracked_ips_count++], ip_str, 63);
    }
    return 0;
}

int is_private_ip(const char* ip_str) {
    struct in_addr addr;
    inet_pton(AF_INET, ip_str, &addr);
    uint32_t ip = ntohl(addr.s_addr);
    if ((ip >= 0x0A000000 && ip <= 0x0AFFFFFF) ||
        (ip >= 0xAC100000 && ip <= 0xAC1FFFFF) ||
        (ip >= 0xC0A80000 && ip <= 0xC0A8FFFF) ||
        (ip >= 0xA9FE0000 && ip <= 0xA9FEFFFF) ||
        (ip >= 0x64400000 && ip <= 0x647FFFFF) ||
        (ip >= 0x7F000000 && ip <= 0x7FFFFFFF)) {
        return 1;
    }
    return 0;
}

const char* get_cached_location(const char* ip) {
    for (int i = 0; i < geo_cache_count; i++)
        if (strcmp(geo_cache[i].ip, ip) == 0) return geo_cache[i].location;
    return NULL;
}

void cache_location(const char* ip, const char* location) {
    if (geo_cache_count < MAX_GEO_CACHE) {
        strncpy(geo_cache[geo_cache_count].ip, ip, 63);
        strncpy(geo_cache[geo_cache_count].location, location, 255);
        geo_cache_count++;
    }
}

void get_location_info(const char* ip_str, char* result_buf, size_t buf_size) {
    if (is_private_ip(ip_str)) {
        snprintf(result_buf, buf_size, "Private IP");
        return;
    }
    
    const char* cached = get_cached_location(ip_str);
    if (cached) {
        strncpy(result_buf, cached, buf_size - 1);
        result_buf[buf_size-1] = '\0';
        return;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) {
        snprintf(result_buf, buf_size, "Location unknown");
        return;
    }

    int timeout = 5000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    struct hostent *host = gethostbyname("ip-api.com");
    if (host == NULL) {
        closesocket(sock);
        snprintf(result_buf, buf_size, "Location unknown");
        return;
    }

    struct sockaddr_in server;
    server.sin_family = AF_INET;
    server.sin_port = htons(80);
    memcpy(&server.sin_addr, host->h_addr_list[0], host->h_length);

    if (connect(sock, (struct sockaddr*)&server, sizeof(server)) == SOCKET_ERROR) {
        closesocket(sock);
        snprintf(result_buf, buf_size, "Location unknown");
        return;
    }

    char request[512];
    snprintf(request, sizeof(request),
             "GET /json/%s?fields=lat,lon,countryCode,city,regionName,isp HTTP/1.1\r\n"
             "Host: ip-api.com\r\n"
             "Connection: close\r\n\r\n", ip_str);

    if (send(sock, request, strlen(request), 0) == SOCKET_ERROR) {
        closesocket(sock);
        snprintf(result_buf, buf_size, "Location unknown");
        return;
    }

    char response[32768];
    int total_received = 0;
    int received;
    while ((received = recv(sock, response + total_received, sizeof(response) - total_received - 1, 0)) > 0) {
        total_received += received;
        if (total_received >= (int)sizeof(response) - 1) break;
    }
    response[total_received] = '\0';
    closesocket(sock);

    char *body = strstr(response, "\r\n\r\n");
    if (!body) {
        snprintf(result_buf, buf_size, "Location unknown");
        cache_location(ip_str, result_buf);
        return;
    }
    body += 4;

    char *lat_start = strstr(body, "\"lat\":");
    char *lon_start = strstr(body, "\"lon\":");
    char *country_start = strstr(body, "\"countryCode\":");
    char *city_start = strstr(body, "\"city\":");
    char *region_start = strstr(body, "\"regionName\":");
    
    if (lat_start && lon_start) {
        float lat, lon;
        char country_code[8] = "";
        char city[64] = "";
        char region[64] = "";
        
        if (sscanf(lat_start + 6, "%f", &lat) == 1 && sscanf(lon_start + 6, "%f", &lon) == 1) {
            if (country_start) {
                char *p = country_start + 14;
                while (*p == ' ' || *p == '\t') p++;
                if (*p == '"') {
                    p++;
                    int i = 0;
                    while (*p && *p != '"' && i < 7) country_code[i++] = *p++;
                    country_code[i] = '\0';
                }
            }
            if (city_start) {
                char *p = city_start + 6;
                while (*p == ' ' || *p == '\t') p++;
                if (*p == '"') {
                    p++;
                    int i = 0;
                    while (*p && *p != '"' && i < 63) city[i++] = *p++;
                    city[i] = '\0';
                }
            }
            if (region_start) {
                char *p = region_start + 12;
                while (*p == ' ' || *p == '\t') p++;
                if (*p == '"') {
                    p++;
                    int i = 0;
                    while (*p && *p != '"' && i < 63) region[i++] = *p++;
                    region[i] = '\0';
                }
            }
            
            if (strlen(country_code) > 0) {
                if (strlen(city) > 0 && strlen(region) > 0)
                    snprintf(result_buf, buf_size, "%.4f,%.4f (%s, %s, %s)", lat, lon, country_code, region, city);
                else if (strlen(city) > 0)
                    snprintf(result_buf, buf_size, "%.4f,%.4f (%s, %s)", lat, lon, country_code, city);
                else
                    snprintf(result_buf, buf_size, "%.4f,%.4f (%s)", lat, lon, country_code);
            } else {
                snprintf(result_buf, buf_size, "%.4f,%.4f (?)", lat, lon);
            }
            cache_location(ip_str, result_buf);
            return;
        }
    }
    snprintf(result_buf, buf_size, "Location unknown");
    cache_location(ip_str, result_buf);
}

void log_to_file(const char* ip_str, uint16_t port) {
    if (is_duplicate_ip(ip_str)) return;
    
    char location[256];
    get_location_info(ip_str, location, sizeof(location));

    FILE* file = fopen(LOG_FILENAME, "a");
    if (file) {
        fprintf(file, "[FOUND] %s - %s\n", ip_str, location);
        fclose(file);
    }
    printf("[FOUND] %s - %s\n", ip_str, location);
    fflush(stdout);
    Sleep(2000);
}

void packet_handler(u_char* param, const struct pcap_pkthdr* header, const u_char* packet) {
    const int payload_offset = 14 + 20 + 8;
    if (header->caplen < (bpf_u_int32)payload_offset) return;
    const u_char* stun_payload = packet + payload_offset;
    uint32_t stun_len = header->caplen - payload_offset;
    if (stun_len < 20) return;

    uint32_t magic_cookie = ntohl(*(uint32_t*)(stun_payload + 4));
    if (magic_cookie != STUN_MAGIC_COOKIE) return;

    uint16_t message_length = ntohs(*(uint16_t*)(stun_payload + 2));
    if (stun_len < (uint32_t)(20 + message_length)) return;

    uint32_t offset = 20;
    while (offset < (uint32_t)(20 + message_length)) {
        if (offset + 4 > stun_len) break;
        uint16_t attr_type = ntohs(*(uint16_t*)(stun_payload + offset));
        uint16_t attr_len = ntohs(*(uint16_t*)(stun_payload + offset + 2));
        if (offset + 4 + attr_len > stun_len) break;

        if (attr_type == ATTR_XOR_PEER_ADDRESS) {
            const u_char* attr_value = stun_payload + offset + 4;
            uint8_t protocol_family = attr_value[1];
            if (protocol_family == 0x01 && attr_len >= 8) {
                uint16_t raw_port = (attr_value[2] << 8) | attr_value[3];
                uint16_t real_port = raw_port ^ (STUN_MAGIC_COOKIE >> 16);
                uint32_t raw_ip = ((uint32_t)attr_value[4] << 24) | ((uint32_t)attr_value[5] << 16) | ((uint32_t)attr_value[6] << 8) | attr_value[7];
                uint32_t real_ip = raw_ip ^ STUN_MAGIC_COOKIE;
                struct in_addr ip_addr;
                ip_addr.s_addr = htonl(real_ip);
                char* ip_str = inet_ntoa(ip_addr);
                if (ip_str != NULL) {
                    log_to_file(ip_str, real_port);
                }
            }
            break;
        }
        offset += 4 + ((attr_len + 3) & ~3);
    }
}

int main(void) {
    pcap_if_t* alldevs;
    pcap_if_t* d;
    int inum;
    int i = 0;
    pcap_t* adhandle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fcode;

    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);

    if (pcap_findalldevs_ex(PCAP_SRC_IF_STRING, NULL, &alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding interfaces: %s\n", errbuf);
        return 1;
    }

    for (d = alldevs; d != NULL; d = d->next) {
        printf("[%d] %s", ++i, d->name);
        if (d->description) printf(" (%s)\n", d->description);
        else printf(" (No description)\n");
    }

    if (i == 0) {
        printf("\nNo interfaces found! Make sure Npcap is installed.\n");
        return -1;
    }

    printf("Enter interface number (1-%d): ", i);
    if (scanf("%d", &inum) != 1 || inum < 1 || inum > i) {
        printf("Invalid choice.\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    for (d = alldevs, i = 0; i < inum - 1; d = d->next, i++);

    if ((adhandle = pcap_open(d->name, 65536, PCAP_OPENFLAG_PROMISCUOUS, 1000, NULL, errbuf)) == NULL) {
        fprintf(stderr, "\nFailed to open adapter. Run console as Administrator.\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    if (pcap_compile(adhandle, &fcode, "udp", 1, PCAP_NETMASK_UNKNOWN) < 0) {
        fprintf(stderr, "\nError compiling filter.\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    if (pcap_setfilter(adhandle, &fcode) < 0) {
        fprintf(stderr, "\nError setting filter.\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    printf("\nStarting STUN traffic capture on adapter...\n");
    printf("Unique IP addresses are saved to: %s\n", LOG_FILENAME);
    printf("Press Ctrl+C to exit.\n\n");

    pcap_freealldevs(alldevs);
    pcap_loop(adhandle, 0, packet_handler, NULL);
    WSACleanup();
    return EXIT_SUCCESS;
}