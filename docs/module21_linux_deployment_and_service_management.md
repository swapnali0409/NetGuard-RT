# Module 21: Linux Deployment and Service Management

## 1. Objective

Deploy NetGuard-RT as a continuously running Linux service with
restricted privileges, automatic process recovery, configurable
runtime paths, persistent logging and dashboard integration.

## 2. Deployment Environment

- Ubuntu running inside VirtualBox.
- systemd version 255.
- Linux loopback interface.
- Virtual Modbus TCP PLC on port 1502.
- Dedicated non-root NetGuard service account.

## 3. Continuous Capture Mode

The NETGUARD_CAPTURE_COUNT setting now accepts zero to enable
continuous monitoring.

Finite capture counts remain supported for testing and
performance benchmarking.

The continuous capture test produced the following results:

| Parameter | Result |
|---|---|
| Generated packets | 250 |
| Received packets | 250 |
| Processed packets | 250 |
| Reported PCAP drops | 0 |
| Final queue depth | 0 |
| Final telemetry state | stopped |
| Exit status | 0 |

## 4. Installation Architecture

| Location | Purpose |
|---|---|
| /usr/local/libexec/netguard/ | Installed executable |
| /etc/netguard/ | Runtime configuration |
| /var/lib/netguard/ | Security logs and performance telemetry |
| /etc/systemd/system/netguard.service | Service definition |
| /etc/logrotate.d/netguard | Log rotation configuration |

The executable is root-owned. The service account owns the
runtime data, while the designated local operator group has
read access.

## 5. Deployment Files

The following files are maintained in the deploy directory:

- install_engine.sh
- netguard.env
- netguard.service
- netguard.logrotate

Installation is performed using:

    bash deploy/install_engine.sh

The installer preserves existing runtime logs and environment
configuration. It does not automatically start or enable
the service.

## 6. Systemd Service Management

Start the service:

    sudo systemctl start netguard.service

Check service status:

    systemctl status netguard.service

View service messages:

    sudo journalctl -u netguard.service -f

Stop the service:

    sudo systemctl stop netguard.service

Optional startup registration:

    sudo systemctl enable netguard.service

Disable automatic startup:

    sudo systemctl disable netguard.service

## 7. Restricted Service Privileges

The service runs as a dedicated non-root user and receives
CAP_NET_RAW through systemd ambient capabilities.

| Parameter | Observed result |
|---|---|
| Service user | netguard |
| UID | 997 |
| Effective UID | 997 |
| Effective capability mask | 0000000000002000 |
| Bounding capability mask | 0000000000002000 |
| Ambient capability mask | 0000000000002000 |
| NoNewPrivs | 1 |

Additional systemd restrictions protect system directories,
home directories, kernel configuration and device access.

The initial service configuration disables STM32 notification,
heartbeat transmission and kernel FIFO publishing.

## 8. Dashboard Integration

The dashboard supports an optional deployment state directory.

Run from the dashboard directory:

    NETGUARD_STATE_DIR=/var/lib/netguard python app.py

The dashboard remains accessible on the local Flask endpoint:

    http://127.0.0.1:5000

Development-mode paths remain supported when the environment
variable is not provided.

The initial live Modbus experiment verified:

- Security alerts: 1.
- Packets processed: 20.
- Linux engine telemetry: live.

## 9. Automatic Failure Recovery

The service is configured with Restart=on-failure and
a two-second restart delay.

An unexpected process termination was simulated using SIGKILL.

| Parameter | Before | After |
|---|---|---|
| Process ID | 17822 | 24197 |
| Restart counter | 0 | 1 |
| Service state | active | active |
| Stored security alerts | 1 | 1 |

Systemd automatically restarted the engine. The dashboard
received telemetry from the new process and retained the
existing security record.

## 10. Log Rotation

The deployment configuration provides:

- Daily rotation.
- Additional 1 MiB size threshold checked by logrotate.
- Retention of seven rotated files per log.
- Compression of older archives.
- Skipping empty log files.
- Restricted log ownership and permissions.

The existing logger opens and closes files for each event,
allowing new events to be recorded after rotation.

The dashboard reads numbered plain-text and gzip-compressed
archives as well as the active log file.

Two forced rotations were validated. The dashboard retained
both security alerts after rotation and compression.

Dashboard totals represent retained records, not an
unlimited lifetime event count.

## 11. Graceful Service Shutdown

A managed systemctl stop operation delivered SIGTERM.

Observed results:

| Parameter | Result |
|---|---|
| Received packets | 11 |
| Processed packets | 11 |
| Shutdown-discarded packets | 0 |
| Final queue depth | 0 |
| Final performance state | stopped |
| Dashboard state | stopped |
| Service state | inactive |
| Main PID | 0 |

## 12. Regression Testing

Linux regression suite:

    cd linux_engine
    bash tests/run_security_regression.sh

Results:

- Test suites passed: 8.
- Individual test cases passed: 74.
- Failed suites: 0.

Dashboard archive tests:

    cd dashboard
    python3 -m unittest discover -s tests -p 'test_log_rotation.py' -v

Results:

- Tests passed: 2.
- Failures: 0.

## 13. Limitations

- Deployment was validated on Ubuntu VirtualBox.
- The service is restricted to local Modbus monitoring.
- Physical STM32 and kernel-driver integration were excluded.
- Actual firewall enforcement was not tested.
- Logrotate size checks depend on the configured execution schedule.
- Automatic startup across an actual system reboot was not tested.
- The dashboard uses a local Flask development server.
- Production security certification and industrial deployment
  validation remain outside the scope of this prototype.

## 14. Status

Module 21 Linux deployment, service management, automatic
recovery, log rotation and regression validation completed.
