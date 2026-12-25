#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>

#include "firewall.h"

int firewall_block_lab(const char *ip)
{
    if (ip == NULL ||
        strcmp(ip, "192.0.2.2") != 0)
    {
        printf("[FIREWALL] IP outside permitted lab scope\n");
        return -1;
    }

    pid_t pid = fork();

    if (pid < 0)
    {
        perror("fork failed");
        return -1;
    }

    if (pid == 0)
    {
        execl("/usr/sbin/ip", "ip",
              "netns", "exec", "ng-fw",
              "/usr/sbin/nft",
              "add", "element",
              "inet", "netguard", "blocked_ips",
              "{ 192.0.2.2 timeout 10s }",
              (char *)NULL);

        _exit(127);
    }

    int status;
    pid_t result;

    do
    {
        result = waitpid(pid, &status, 0);
    }
    while (result == -1 && errno == EINTR);

    if (result == -1)
    {
        perror("waitpid failed");
        return -1;
    }

    if (WIFEXITED(status) &&
        WEXITSTATUS(status) == 0)
    {
        printf("[FIREWALL] Lab block successful: %s\n", ip);
        return 0;
    }

    printf("[FIREWALL] Blocking failed\n");

    return -1;
}
