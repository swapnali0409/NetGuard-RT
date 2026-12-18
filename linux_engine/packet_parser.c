#include <stdio.h>
#include <pcap.h>
#include <stdint.h>
#include <net/ethernet.h>
#include <arpa/inet.h>

int count = 0;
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
