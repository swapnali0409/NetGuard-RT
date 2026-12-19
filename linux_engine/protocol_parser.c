#include <stdio.h>
#include <pcap.h>
#include <stdint.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <string.h>

int count = 0;
void parse_tcp(const u_char *data, unsigned int len)
{
struct tcphdr tcp;
if(len < 20)
{
printf("Incomplete TCP header\n");
return;
}

memcpy(&tcp, data, sizeof(tcp));
unsigned int header_length = tcp.doff*4;

if(header_length < 20 || header_length > len)
{
printf("Invalid TCP header length\n");
return;
}
 printf("\n----- TCP Header ------\n");
printf("Source port: %u\n", ntohs(tcp.source));
printf("Destination port: %u\n", ntohs(tcp.dest));
printf("TCP Header Length: %u bytes\n", header_length);
printf("Sequence Number: %u\n",ntohl(tcp.seq));
printf("Acknowledgment Number: %u\n", ntohl(tcp.ack_seq));

printf("TCP Flags: ");

if (tcp.syn) printf("SYN ");
if (tcp.ack) printf("ACK ");
if (tcp.fin) printf("FIN ");
if (tcp.rst) printf("RST ");
if (tcp.psh) printf("PSH ");
if (tcp.urg) printf("URG ");
 
printf("\n");
}

void parse_udp(const u_char *data, unsigned int len)
{
struct udphdr udp;
if(len < 8)
{
printf("Incomplete UDP header\n");
return;
}

memcpy(&udp, data, sizeof(udp));
unsigned int udp_length = ntohs(udp.len);
if(udp_length < 8 || udp_length > len)
{
printf("Invalid UDP length\n");
return;
}

printf("\n-----UDP Header -----\n");
printf("Source Port: %u\n", ntohs(udp.source));
printf("Destination Port: %u\n", ntohs(udp.dest));
printf("UDP Length: %u bytes\n", udp_length);
printf("UDP Payload Length: %u bytes\n", udp_length - 8);
}

void parse_icmp(const u_char *data, unsigned int len)
{
if(len < 8)
{
printf("Incomplete ICMP header\n");
return ;
}

printf("\n----ICMP Header----\n");
printf("ICMP Type: %u\n", data[0]);
printf("ICMP Code: %u\n", data[1]);

switch(data[0])
{
case 0:
printf("Message: Echo Reply\n");
break;

case 8:
  printf("Message: Echo Request\n");
  break;

case 3:
  printf("Message: Destination Unreachable\n");
  break;

case 11:
  printf("Message: Time Exceeded\n");
  break;
default:
printf("Message: Other ICMP Type\n");
}
}


void parse_ipv4(const u_char *packet, unsigned int caplen)
{
struct iphdr ip;

if(caplen < 14+20)
{
printf("Incompleted IPv4 header\n");
return ;
}

memcpy(&ip, packet+14, sizeof(ip));
unsigned int header_length = ip.ihl*4;
unsigned int total_length = ntohs(ip.tot_len);

 if(ip.version != 4 || header_length <20 ||total_length < header_length || caplen < 14 + total_length)
{
printf("Invalid IPv4 packet\n");
return ;
}

char source_ip[INET_ADDRSTRLEN];
char destination_ip[INET_ADDRSTRLEN];

if (!inet_ntop(AF_INET, &ip.saddr, source_ip, sizeof(source_ip))||
!inet_ntop(AF_INET, &ip.daddr, destination_ip, sizeof(destination_ip)))
{
printf("IP adderss conversion failed\n");
return;
}
 

printf("\n--- IPv4 Header----\n");
printf("IP Version: %u\n", ip.version);
printf("Source IP: %s\n",source_ip);
printf("Dstination IP: %s\n",destination_ip);
printf("IP Header Length: %u bytes\n",header_length);
printf("Total IP Length: %u bytes\n", ntohs(ip.tot_len));
printf("TTL: %u\n",ip.ttl);
printf("Protocol Number: %u\n", ip.protocol);

if(ntohs(ip.frag_off)&0x3FFF)
{
printf("Fragmented IPv4 packet\n");
return;
}

const u_char *data = packet +14 +header_length;
unsigned int data_length = total_length - header_length;


switch(ip.protocol)
{
case 1:
printf("IP Protocol: ICMP\n");
parse_icmp(data, data_length);
break;
case 6:
printf("IP Protocol: TCP\n");
parse_tcp(data, data_length);
break;
case 17:
printf("IP Protocol: UDP\n");
parse_udp(data, data_length);
break;

default:
printf("IP Protocol: Other\n");
}
}

void packet_handler(u_char *args, 
                    const struct pcap_pkthdr *header,
                    const u_char *packet)
{
(void)args;

count++;

if(header->caplen < sizeof(struct ether_header))
{
printf("Incomplete Ethernet header\n");
return;
}

const struct ether_header *eth = (const struct ether_header *)packet;

printf("\n======= Packet %d =======\n",count);
printf(" Packet Length: %u bytes\n", header->len);

printf("Source MAC: ");
 for(int i = 0 ;i <6; i++)
{
printf("%02X" , eth->ether_shost[i]);
if(i<5)
printf(":");
}

printf("\nDestination MAC: ");
for(int i = 0 ; i<6; i++)
{
printf("%02X" , eth->ether_dhost[i]);
if(i<5)
printf(":");

}

uint16_t type = ntohs(eth->ether_type);

printf("\nEtherType: 0x%04X\n" , type);

switch(type)
{
case 0x0800:
printf("Protocol: IPv4\n");
parse_ipv4(packet, header->caplen);
break;

case 0x086: 
printf("Protocol: ARP\n"); 
break;  

case 0x086DD: 
printf("Protocol: IPv6\n"); 
break; 

case 0x08100: 
printf("Protocol: VLAN\n"); 
break; 
default:

printf("Protocol: Unknown\n");
}
}
int main()
{
char errbuf[PCAP_ERRBUF_SIZE];
pcap_t *handle;
handle = pcap_open_live("lo",65535,0,1000,errbuf);

if(handle == NULL)
{
printf("Error: %s\n",errbuf);
return 1;
}

if(pcap_datalink(handle)!= DLT_EN10MB)
{
printf("Unsupported data link type\n");
pcap_close(handle);
return 1;
}

printf("===== NetGuard-RT======\n");
printf("Ethernet Header Parsing Started\n");

if(pcap_loop(handle, 8, packet_handler, NULL)== -1)
{
printf("Error: %s\n" , pcap_geterr(handle));
pcap_close(handle);
return 1;
}

pcap_close(handle);
printf("\nPacket parsing completed. \n");
return 0;
}
