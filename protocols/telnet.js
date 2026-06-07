// Stage 6: Telnet honeypot.
// Tiny TCP server that emulates a generic Linux login: prompts for username
// and password (accepts anything after a small artificial delay), then drops
// the attacker into a fake shell. Every line typed is logged as a TELNET_COMMAND
// event. Returns canned but plausible responses for popular recon commands.

const net = require("net");
const crypto = require("crypto");

const EventTypes = require("../shared/eventTypes");
const { buildProtocolEvent } = require("../shared/eventSchema");

const BANNER = "Ubuntu 22.04.3 LTS\r\n";
const LOGIN_PROMPT = "login: ";
const PASSWORD_PROMPT = "Password: ";
const SHELL_PROMPT = (user) => `${user || "root"}@srv-prod-01:~$ `;
const MAX_LINE = 1024;
const MAX_COMMANDS_PER_SESSION = 200;

// Telnet IAC/option negotiation bytes — strip them so we read clean text.
function stripTelnet(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0xff /* IAC */ && i + 2 < buf.length) {
      // IAC + command + option => skip 3 bytes
      i += 2;
      continue;
    }
    if (b === 0x00) continue; // NUL after CR per Telnet RFC
    out.push(b);
  }
  return Buffer.from(out);
}

function fakeShellResponse(cmd) {
  const c = cmd.trim().toLowerCase();
  if (!c) return "";
  if (c === "whoami") return "root\r\n";
  if (c === "id") return "uid=0(root) gid=0(root) groups=0(root)\r\n";
  if (c === "uname" || c === "uname -a")
    return "Linux srv-prod-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n";
  if (c === "hostname") return "srv-prod-01\r\n";
  if (c === "pwd") return "/root\r\n";
  if (c === "ls" || c === "ls -la" || c.startsWith("ls "))
    return "total 24\r\ndrwx------  4 root root 4096 Apr 25 09:11 .\r\ndrwxr-xr-x 18 root root 4096 Apr 22 11:02 ..\r\n-rw-------  1 root root  142 Apr 24 10:00 .bash_history\r\n-rw-r--r--  1 root root  571 Apr 22 11:02 .bashrc\r\ndrwx------  2 root root 4096 Apr 22 11:02 .ssh\r\n-rw-r--r--  1 root root   48 Apr 22 11:02 notes.txt\r\n";
  if (c === "cat /etc/passwd")
    return "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\r\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\r\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\r\n";
  if (c === "cat /etc/shadow") return "cat: /etc/shadow: Permission denied\r\n";
  if (c === "ps" || c === "ps aux")
    return "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\nroot         1  0.0  0.1 167896  9684 ?        Ss   Apr22   0:01 /sbin/init\r\nroot       824  0.0  0.0  72308  6240 ?        Ss   Apr22   0:00 /usr/sbin/sshd -D\r\nroot      1532  0.0  0.0  10120  2048 pts/0    Ss   09:11   0:00 -bash\r\n";
  if (c.startsWith("wget ") || c.startsWith("curl ")) {
    return "fetching... 100%\r\nsaved.\r\n";
  }
  if (c.startsWith("echo "))
    return cmd.slice(5) + "\r\n";
  if (c === "exit" || c === "logout" || c === "quit") return "__EXIT__";
  // Everything else: pretend the command was found but returned nothing.
  return "";
}

function startTelnetHoneypot({ port = 2323, host = "0.0.0.0", logger, ipTracker }) {
  const server = net.createServer((socket) => {
    const srcIp = String(socket.remoteAddress || "").replace(/^::ffff:/, "");
    const sessionKey = crypto.randomBytes(8).toString("hex");
    let buffer = Buffer.alloc(0);
    let stage = "username"; // username -> password -> shell
    let username = "";
    let commandCount = 0;
    let closed = false;

    function emit(ev) {
      const event = buildProtocolEvent({
        protocol: "telnet",
        srcIp,
        sessionKey,
        clientId: "telnet-client",
        ...ev,
      });
      logger.log(event);
      if (ipTracker) {
        for (const d of ipTracker.process(event)) logger.log(d);
      }
    }

    function close(reason) {
      if (closed) return;
      closed = true;
      emit({ eventType: EventTypes.TELNET_DISCONNECT, method: "CLOSE", meta: { reason } });
      try { socket.end(); } catch {}
    }

    emit({ eventType: EventTypes.TELNET_CONNECT, method: "CONNECT" });

    // Generic Linux-looking banner.
    socket.write(BANNER);
    socket.write(LOGIN_PROMPT);

    socket.setNoDelay(true);
    socket.setTimeout(Number(process.env.TELNET_IDLE_MS || 90 * 1000));
    socket.on("timeout", () => close("idle_timeout"));
    socket.on("error", () => close("socket_error"));
    socket.on("close", () => close("client_closed"));

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, stripTelnet(chunk)]);
      if (buffer.length > MAX_LINE * 8) {
        // Bail out on absurd input (DoS protection).
        close("buffer_overflow");
        return;
      }
      let nl;
      while ((nl = buffer.indexOf(0x0a)) !== -1) {
        let line = buffer.slice(0, nl).toString("utf8");
        buffer = buffer.slice(nl + 1);
        // Strip trailing CR
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line.length > MAX_LINE) line = line.slice(0, MAX_LINE);

        if (stage === "username") {
          username = line.slice(0, 64);
          stage = "password";
          socket.write(PASSWORD_PROMPT);
          continue;
        }
        if (stage === "password") {
          const password = line.slice(0, 128);
          emit({
            eventType: EventTypes.TELNET_LOGIN_ATTEMPT,
            method: "AUTH",
            meta: { username, password },
          });
          // Accept any credentials.
          emit({
            eventType: EventTypes.TELNET_LOGIN_SUCCESS,
            method: "AUTH",
            meta: { username },
          });
          stage = "shell";
          socket.write("\r\nLast login: Tue Apr 28 11:23:41 2026 from 10.0.0.5\r\n");
          socket.write(SHELL_PROMPT(username || "root"));
          continue;
        }
        // Shell stage
        const cmd = line.trim();
        commandCount++;
        emit({
          eventType: EventTypes.TELNET_COMMAND,
          method: "EXEC",
          path: cmd.split(/\s+/)[0] || "",
          meta: { command: cmd, full: line.slice(0, MAX_LINE) },
        });
        const reply = fakeShellResponse(cmd);
        if (reply === "__EXIT__") {
          socket.write("logout\r\n");
          close("user_logout");
          return;
        }
        if (reply) socket.write(reply);
        if (commandCount >= MAX_COMMANDS_PER_SESSION) {
          close("command_cap");
          return;
        }
        socket.write(SHELL_PROMPT(username || "root"));
      }
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      console.log(`Telnet honeypot listening on telnet://${host}:${port}`);
      resolve(server);
    });
  });
}

module.exports = { startTelnetHoneypot };
