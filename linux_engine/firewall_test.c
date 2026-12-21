#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>

int main(void)
{
    printf("===== NetGuard-RT Firewall Test =====\n");
    fflush(stdout);

    pid_t pid = fork();

    if (pid < 0)
    {
        perror("fork failed");
        return 1;
    }

    if (pid == 0)
    {
        execlp("ip", "ip",
               "netns", "exec", "ng-fw",
               "nft", "list", "table",
               "inet", "netguard",
               (char *)NULL);

        perror("execlp failed");
        _exit(1);
    }

    int status;

    if (waitpid(pid, &status, 0) == -1)
    {
        perror("waitpid failed");
        return 1;
    }

    if (WIFEXITED(status) &&
        WEXITSTATUS(status) == 0)
    {
        printf("[PASS] Firewall communication successful\n");
        return 0;
    }

    printf("[FAIL] Firewall command failed\n");

    return 1;
}
