#include <linux/module.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/errno.h>

#define QUEUE_SIZE 8
#define EVENT_SIZE 128

struct security_event
{
    char data[EVENT_SIZE];
    size_t length;
};

static struct security_event queue[QUEUE_SIZE];

static unsigned int head;
static unsigned int tail;
static unsigned int queued;

static DEFINE_MUTEX(queue_lock);

/* Write an event into the queue */

static ssize_t netguard_write(
    struct file *file,
    const char __user *buf,
    size_t count,
    loff_t *offset)
{
    char input[EVENT_SIZE];

    if (count == 0)
        return 0;

    if (count > EVENT_SIZE)
        return -EMSGSIZE;

    if (copy_from_user(input, buf, count))
        return -EFAULT;

    mutex_lock(&queue_lock);

    if (queued == QUEUE_SIZE)
    {
        mutex_unlock(&queue_lock);
        return -ENOSPC;
    }

    memcpy(queue[tail].data, input, count);
    queue[tail].length = count;

    tail = (tail + 1) % QUEUE_SIZE;
    queued++;

    mutex_unlock(&queue_lock);

    return count;
}

/* Read and remove the oldest event */

static ssize_t netguard_read(
    struct file *file,
    char __user *buf,
    size_t count,
    loff_t *offset)
{
    size_t length;

    if (count == 0)
        return 0;

    mutex_lock(&queue_lock);

    if (queued == 0)
    {
        mutex_unlock(&queue_lock);
        return 0;
    }

    length = queue[head].length;

    if (count < length)
    {
        mutex_unlock(&queue_lock);
        return -EMSGSIZE;
    }

    if (copy_to_user(buf, queue[head].data, length))
    {
        mutex_unlock(&queue_lock);
        return -EFAULT;
    }

    head = (head + 1) % QUEUE_SIZE;
    queued--;

    mutex_unlock(&queue_lock);

    return length;
}

static const struct file_operations netguard_fops = {
    .owner = THIS_MODULE,
    .read = netguard_read,
    .write = netguard_write,
};

static struct miscdevice netguard_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "netguard_events",
    .fops = &netguard_fops,
    .mode = 0600,
};

static int __init netguard_init(void)
{
    return misc_register(&netguard_device);
}

static void __exit netguard_exit(void)
{
    misc_deregister(&netguard_device);
}

module_init(netguard_init);
module_exit(netguard_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Swapnali Rathod");
MODULE_DESCRIPTION("NetGuard-RT Kernel Event FIFO");
MODULE_VERSION("1.0");
