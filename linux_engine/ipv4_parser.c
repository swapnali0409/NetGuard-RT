#include <stdio.h>
#include <pcap.h>
#include <stdint.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <netinet/ip.h>

int count = 0;
void parse_ipv4(const u_char *packet, unsigned int caplen)
{

if(caplen < 14+20)
{
printf("Incompleted IPv4 header\n");
return ;
}

const struct iphdr *ip = (const struct iphdr *)(packet +14);

unsigned int header_length = ip->ihl *4;
 if(ip->version != 4 || header_length <20 || caplen < 14 + header_length ||ntohs(ip->tot_len) < header_length)
{
printf("Invalid IPv4 header\n");
return ;
}

char source_ip[INET_ADDRSTRLEN];
char destination_ip[INET_ADDRSTRLEN];

inet_ntop(AF_INET, &ip->saddr, source_ip, sizeof(source_ip));
inet_ntop(AF_INET, &ip->daddr, destination_ip, sizeof(destination_ip)); 

printf("\n--- IPv4 Header----\n");
printf("IP Version: %u\n", ip->version);
printf("Source IP: %s\n",source_ip);
printf("Dstination IP: %s\n",destination_ip);
printf("IP Header Length: %u bytes\n",header_length);
printf("Total IP Length: %u bytes\n", ntohs(ip->tot_len));
printf("TTL: %u\n",ip->ttl);
printf("Protocol Number: %u\n", ip->protocol);
switch(ip->protocol)
{
case 1:
printf("IP Protocol: ICMP\n");
break;
case 6:
printf("IP Protocol: TCP\n");
break;
case 17:
printf("IP Protocol: UDP\n");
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
