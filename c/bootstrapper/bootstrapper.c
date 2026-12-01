// File: c/bootstrapper/bootstrapper.c
// Bootstrapper ELF for Phone C - launches frida-server and establishes reverse tunnel

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <math.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <time.h>
#include <android/sensor.h>
#include <android/looper.h>

#define FRIDA_SERVER_PATH "/data/local/tmp/frida-server"
#define FRIDA_SERVER_PORT 27042
#define TUNNEL_LISTEN_PORT 7080
#define MAX_BUFFER 4096

// Runtime overrides. --frida-path really changes the binary we exec, and
// host-key checking is only weakened by an explicit insecure flag.
static const char *g_frida_path = FRIDA_SERVER_PATH;
static int g_insecure_ssh = 0;
static int g_allow_insecure_raw_tunnel = 0;

// Resolve the known_hosts path from config/env, expanding a leading '~'.
static const char *known_hosts_file(void) {
    const char *path = getenv("BUGXHUNTER_SSH_KNOWN_HOSTS");
    if (!path || !*path) path = getenv("SSH_KNOWN_HOSTS");
    static char buf[1024];
    const char *home = getenv("HOME");
    if (!path || !*path) {
        snprintf(buf, sizeof(buf), "%s/.ssh/known_hosts", home ? home : "/data/local/tmp");
    } else if (strncmp(path, "~/", 2) == 0) {
        snprintf(buf, sizeof(buf), "%s/%s", home ? home : ".", path + 2);
    } else {
        snprintf(buf, sizeof(buf), "%s", path);
    }
    return buf;
}

// Adaptive policy loop - magnetometer monitoring via ASensorManager
void adaptive_policy_loop() {
    printf("Starting adaptive policy loop (magnetometer monitoring)...\n");
    
    ASensorManager *sensor_manager = ASensorManager_getInstance();
    const ASensor *magnetometer = ASensorManager_getDefaultSensor(sensor_manager, ASENSOR_TYPE_MAGNETIC_FIELD);
    
    if (magnetometer == NULL) {
        printf("No magnetometer available, using simulated readings\n");
    }
    
    ASensorEventQueue *queue = ASensorManager_createEventQueue(sensor_manager, ALooper_forThread(), 0, NULL, NULL);
    if (magnetometer != NULL && queue != NULL) {
        ASensorEventQueue_enableSensor(queue, magnetometer);
        ASensorEventQueue_setEventRate(queue, magnetometer, 100000); // 10Hz
    }
    
    while (1) {
        if (magnetometer != NULL && queue != NULL) {
            ASensorEvent event;
            if (ASensorEventQueue_getEvents(queue, &event, 1) > 0) {
                float x = event.magnetic.x;
                float y = event.magnetic.y;
                float z = event.magnetic.z;
                float magnitude = sqrt(x*x + y*y + z*z);
                
                printf("Magnetometer reading: %.2f uT\n", magnitude);
                
                if (magnitude > 50.0) {
                    printf("High magnetic field detected - adjusting transmission parameters\n");
                }
            }
        } else {
            // Fallback: no sensor available
            printf("Magnetometer unavailable - running in degraded mode\n");
        }
        
        sleep(1); // Check every second
    }
}

// Establish reverse tunnel to operator
int establish_reverse_tunnel(const char* operator_host, int operator_port) {
    // Try SSH reverse tunnel first
    if (access("/system/bin/ssh", X_OK) == 0) {
        printf("SSH available - attempting SSH reverse tunnel\n");
        
        // Fork and exec SSH with reverse tunnel
        pid_t ssh_pid = fork();
        if (ssh_pid == 0) {
            // Child: exec SSH. Host keys are checked against known_hosts;
            // only --insecure-ssh disables that, and never by default.
            char tunnel_spec[64];
            snprintf(tunnel_spec, sizeof(tunnel_spec), "%d:localhost:%d", operator_port, TUNNEL_LISTEN_PORT);
            const char *kh_path = g_insecure_ssh ? "/dev/null" : known_hosts_file();
            char kh_opt[1100];
            snprintf(kh_opt, sizeof(kh_opt), "UserKnownHostsFile=%s", kh_path);
            const char *check_opt = "StrictHostKeyChecking=yes";
            if (g_insecure_ssh) {
                check_opt = "StrictHostKeyChecking=no";
            } else if (access(kh_path, R_OK) != 0) {
                // First use: pin the key on this connection, then verify
                // it on every later one. Never 'no'.
                check_opt = "StrictHostKeyChecking=accept-new";
            }

            execl("/system/bin/ssh", "ssh",
                  "-i", "/data/local/tmp/c2a_key",
                  "-o", kh_opt,
                  "-o", check_opt,
                  "-o", "ServerAliveInterval=30",
                  "-o", "ServerAliveCountMax=3",
                  "-N", "-R", tunnel_spec,
                  operator_host, NULL);
            perror("execl ssh failed");
            _exit(1);
        } else if (ssh_pid < 0) {
            perror("fork");
            // Fall through to raw TCP
        } else {
            // Parent: wait briefly to see if SSH connects
            sleep(2);
            int status;
            pid_t result = waitpid(ssh_pid, &status, WNOHANG);
            if (result == 0) {
                // SSH is still running - success
                printf("SSH reverse tunnel established (PID: %d)\n", ssh_pid);
                return ssh_pid > 0 ? ssh_pid : -1;
            } else {
                printf("SSH failed to connect, falling back to raw TCP\n");
            }
        }
    }
    
    // Raw TCP fallback. The old fixed DEADBEEF/EFBEADDE exchange was a
    // public constant, not authentication: anyone who reached the port
    // could pass it and issue control commands. It is removed entirely.
    // A raw tunnel is unauthenticated, so it is available only after an
    // explicit opt-in; the SSH tunnel remains the default path.
    if (!g_allow_insecure_raw_tunnel) {
        fprintf(stderr, "Raw TCP fallback is disabled (no authentication). "
                        "Use SSH, or pass --insecure-raw-tunnel to accept the risk.\n");
        return -1;
    }
    printf("WARNING: using unauthenticated raw TCP tunnel\n");
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(operator_port);
    inet_pton(AF_INET, operator_host, &addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(sock);
        return -1;
    }

    printf("Raw TCP reverse tunnel established to operator\n");
    return sock;
}

// Launch frida-server
pid_t launch_frida_server() {
    pid_t pid = fork();
    if (pid == 0) {
        // Child process. Bind only to loopback: the reverse tunnel is
        // the sole remote path, so frida-server needs no public listener.
        execl(g_frida_path, "frida-server", "-l", "127.0.0.1:27042", NULL);
        perror("execl frida-server failed");
        exit(1);
    } else if (pid < 0) {
        perror("fork");
        return -1;
    }
    
    // Parent waits briefly to ensure server starts
    sleep(2);
    
    // Check if process is still alive
    int status;
    pid_t result = waitpid(pid, &status, WNOHANG);
    if (result == pid) {
        printf("frida-server failed to start\n");
        return -1;
    }
    
    printf("frida-server started (PID: %d)\n", pid);
    return pid;
}

// Unified main loop: multiplex commands and proxy data via select()
void main_loop(int tunnel_sock) {
    unsigned char buffer[MAX_BUFFER];
    int local_sock = -1;
    
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = htons(TUNNEL_LISTEN_PORT);
    inet_pton(AF_INET, "127.0.0.1", &local_addr.sin_addr);
    
    while (1) {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(tunnel_sock, &read_fds);
        int max_fd = tunnel_sock;
        
        if (local_sock >= 0) {
            FD_SET(local_sock, &read_fds);
            if (local_sock > max_fd) max_fd = local_sock;
        }
        
        // Try connecting to local service if not connected
        if (local_sock < 0) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock >= 0) {
                int flags = fcntl(sock, F_GETFL, 0);
                fcntl(sock, F_SETFL, flags | O_NONBLOCK);
                connect(sock, (struct sockaddr*)&local_addr, sizeof(local_addr));
                fd_set write_fds;
                FD_ZERO(&write_fds);
                FD_SET(sock, &write_fds);
                struct timeval tv = {0, 100000};
                if (select(sock + 1, NULL, &write_fds, NULL, &tv) > 0) {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
                    if (err == 0) {
                        fcntl(sock, F_SETFL, flags);
                        local_sock = sock;
                        printf("Connected to local service on port %d\n", TUNNEL_LISTEN_PORT);
                    } else {
                        close(sock);
                    }
                } else {
                    close(sock);
                }
            }
        }
        
        struct timeval timeout = {1, 0};
        int activity = select(max_fd + 1, &read_fds, NULL, NULL, &timeout);
        
        if (activity < 0) {
            if (errno == EINTR) continue;
            perror("select");
            break;
        }
        
        if (activity == 0) {
            continue;
        }
        
        // Data from tunnel
        if (FD_ISSET(tunnel_sock, &read_fds)) {
            int bytes = recv(tunnel_sock, buffer, MAX_BUFFER, 0);
            if (bytes <= 0) {
                printf("Tunnel closed\n");
                break;
            }
            
            if (buffer[0] == '{') {
                char* cmd_str = (char*)buffer;
                if (bytes < MAX_BUFFER) cmd_str[bytes] = '\0';
                else cmd_str[MAX_BUFFER - 1] = '\0';
                
                if (strstr(cmd_str, "\"action\":\"START_FRIDA\"") || strstr(cmd_str, "\"action\": \"START_FRIDA\"")) {
                    printf("Command: START_FRIDA\n");
                    launch_frida_server();
                    send(tunnel_sock, "{\"status\":\"ok\"}", 13, 0);
                } else if (strstr(cmd_str, "\"action\":\"STOP_FRIDA\"") || strstr(cmd_str, "\"action\": \"STOP_FRIDA\"")) {
                    printf("Command: STOP_FRIDA\n");
                    /* No shell: system() is unnecessary for a fixed command. */
                    pid_t pk = fork();
                    if (pk == 0) {
                        execlp("pkill", "pkill", "-x", "frida-server", (char *)NULL);
                        _exit(127);
                    } else if (pk > 0) {
                        int st = 0;
                        waitpid(pk, &st, 0);
                    }
                    send(tunnel_sock, "{\"status\":\"ok\"}", 13, 0);
                } else if (strstr(cmd_str, "\"action\":\"KILL\"") || strstr(cmd_str, "\"action\": \"KILL\"")) {
                    printf("Command: KILL\n");
                    send(tunnel_sock, "{\"status\":\"ok\"}", 13, 0);
                    break;
                } else {
                    if (local_sock >= 0) {
                        send(local_sock, buffer, bytes, 0);
                    }
                }
            } else {
                if (local_sock >= 0) {
                    send(local_sock, buffer, bytes, 0);
                }
            }
        }
        
        // Data from local service
        if (local_sock >= 0 && FD_ISSET(local_sock, &read_fds)) {
            int bytes = recv(local_sock, buffer, MAX_BUFFER, 0);
            if (bytes <= 0) {
                printf("Local service closed\n");
                close(local_sock);
                local_sock = -1;
            } else {
                send(tunnel_sock, buffer, bytes, 0);
            }
        }
    }
    
    if (local_sock >= 0) close(local_sock);
}

int main(int argc, char* argv[]) {
    const char* operator_host = "127.0.0.1";
    int operator_port = 9090;
    
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--operator-host") == 0 && i + 1 < argc) {
            operator_host = argv[++i];
        } else if (strcmp(argv[i], "--operator-port") == 0 && i + 1 < argc) {
            operator_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--frida-path") == 0 && i + 1 < argc) {
            // Honor the argument directly instead of a compile-time macro.
            g_frida_path = argv[++i];
        } else if (strcmp(argv[i], "--insecure-ssh") == 0) {
            g_insecure_ssh = 1;
        } else if (strcmp(argv[i], "--insecure-raw-tunnel") == 0) {
            g_allow_insecure_raw_tunnel = 1;
        }
    }

    printf("BugXhunter Bootstrapper starting...\n");
    printf("Architecture: %s\n", sizeof(void*) == 8 ? "arm64" : "arm");
    printf("Operator: %s:%d\n", operator_host, operator_port);
    printf("frida-server: %s (127.0.0.1:%d)\n", g_frida_path, FRIDA_SERVER_PORT);
    if (g_insecure_ssh || g_allow_insecure_raw_tunnel) {
        fprintf(stderr, "WARNING: insecure transport options were explicitly enabled\n");
    }
    
    pid_t frida_pid = launch_frida_server();
    if (frida_pid < 0) {
        fprintf(stderr, "Failed to launch frida-server\n");
        return 1;
    }
    
    int tunnel_sock = establish_reverse_tunnel(operator_host, operator_port);
    if (tunnel_sock < 0) {
        fprintf(stderr, "Failed to establish reverse tunnel\n");
        return 1;
    }
    
    pid_t policy_pid = fork();
    if (policy_pid == 0) {
        adaptive_policy_loop();
        exit(0);
    }
    
    main_loop(tunnel_sock);
    
    if (frida_pid > 0) {
        kill(frida_pid, SIGTERM);
    }
    if (policy_pid > 0) {
        kill(policy_pid, SIGTERM);
    }
    close(tunnel_sock);
    
    printf("Bootstrapper shutting down\n");
    return 0;
}
