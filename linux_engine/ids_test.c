#include <stdio.h>

void detect_tcp_attack(unsigned char flags)
{
    if ((flags & 0x03) == 0x03)
        printf("[ALERT] Suspicious SYN + FIN\n");

    else if ((flags & 0x06) == 0x06)
        printf("[ALERT] Suspicious SYN + RST\n");

    else if (flags == 0)
        printf("[ALERT] NULL TCP flags detected\n");

    else if ((flags & 0x3F) == 0x29)
        printf("[ALERT] Possible Xmas scan\n");

    else
        printf("[NORMAL] TCP flags\n");
}

int main()
{
    detect_tcp_attack(0x02);
    detect_tcp_attack(0x10);
    detect_tcp_attack(0x03);
    detect_tcp_attack(0x06);
    detect_tcp_attack(0x00);
    detect_tcp_attack(0x29);

    return 0;
}
