#include <stdio.h>
#include <pcap.h>

int count = 0;

void packet_handler(u_char *args, const struct pcap_pkthdr *header ,
const u_char *packet)
{
(void)args;
(void)packet;
count++;
printf("\npacket number: %d\n",count);
printf("packet length: %u bytes\n",header->len);
printf("capture length: %u bytes\n",header->caplen);
printf("timestamp: %ld.%06ld\n",(long)header->ts.tv_sec,
(long)header->ts.tv_usec);
}

int main()
{
char errbuf[PCAP_ERRBUF_SIZE];
pcap_t *handle;
handle = pcap_open_live("lo",65535,0,1000,errbuf);
if(handle==NULL)
{
printf("Error: %s\n",errbuf);
return 1;
}
printf("==== NetGuard-RT====\n");
printf("capture packet on lo...\n");

if(pcap_loop(handle,8,packet_handler,NULL)== -1)
{
printf("capture error: %s\n",pcap_geterr(handle));
pcap_close(handle);
return 1;
}
pcap_close(handle);
printf("\npacket capturing completed.\n");
return 0;
}

