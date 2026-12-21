#include <stdio.h>
#include "firewall.h"

int main(void)
{
    printf("\n===== PROTECTED SCOPE TEST =====\n");

    if (firewall_block_lab("192.168.1.1") != -1)
        return 1;

    if (firewall_block_lab("127.0.0.1") != -1)
        return 1;

    printf("\n===== LAB ENFORCEMENT TEST =====\n");

    if (firewall_block_lab("192.0.2.2") == 0)
    {
        printf("[PASS] Firewall module test\n");
        return 0;
    }

    printf("[FAIL] Firewall module test\n");

    return 1;
}
