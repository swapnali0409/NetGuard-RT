#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>

int main(void)
{
    printf("===== Firewall Blocking Test =====\n");
    fflush(stdout);

    pid_t pid = fork();

    if (pid < 0)
    {
        perror("fork failed");
        return 1;
    }

    if (pid == 0)
    {
        execl("/usr/sbin/ip", "ip",
              "netns", "exec", "ng-fw",
              "/usr/sbin/nft",
              "add", "element",
              "inet", "netguard", "blocked_ips",
              "{ 192.0.2.2 timeout 30s }",
              (char *)NULL);

        perror("exec failed");
        _exit(1);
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
        return 1;
    }

    if (WIFEXITED(status) &&
        WEXITSTATUS(status) == 0)
    {
        printf("[PASS] Lab firewall block applied\n");
        return 0;
    }

    printf("[FAIL] Firewall command failed\n");

    return 1;
}
