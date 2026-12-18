#include <stdio.h>
#include <pcap.h>

int main()
{
pcap_if_t *devices = NULL;
pcap_if_t *device;

char errbuf[PCAP_ERRBUF_SIZE];
int count = 0;
if(pcap_findalldevs(&devices,errbuf)==-1)
{
printf("Error: %s\n",errbuf);
return 1;
}

printf("===== NetGuard-RT====\n");
printf("Available Network Interface");

for(device = devices;
device !=NULL;
device = device->next)
{
count++;
printf("%d. %s\n", count, device->name);
if(device->description != NULL)
{
printf("Description: %s\n", device->description);
}
}

printf("\nTotal Interface: %d\n",count);
pcap_freealldevs(devices);
return 0;
}

