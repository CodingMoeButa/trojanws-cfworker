// 流量转发模块
// 参考自 _worker.js 中的 forwardataTCP / connectStreams / forwardataudp
import { connect } from 'cloudflare:sockets';
import { sha224 } from './sha224';

// cloudflare:sockets 未导出命名类型 Socket，用 connect 的返回类型推导
export type Socket = ReturnType<typeof connect>;

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;

// DNS over TCP 服务器（按需求使用 Google 8.8.8.8）
const DNS_TCP_HOST = '8.8.8.8';
const DNS_TCP_PORT = 53;

export function closeSocketQuietly(socket: WebSocket): void {
  try {
    if (
      socket.readyState === WS_READY_STATE_OPEN ||
      socket.readyState === WS_READY_STATE_CLOSING
    ) {
      socket.close();
    }
  } catch {
    // ignore
  }
}

export interface ProxyConfig {
  type: 'direct' | 'socks5' | 'http' | 'https';
  host: string;
  port: number;
  username?: string;
  password?: string;
}

/**
 * 解析 PROXY_URL 字符串，支持:
 * - 直接地址: ip / domain / ip:port / domain:port
 * - IPv6: [host]:port
 * - SOCKS5: socks5://[user:pass@]host:port
 * - HTTP: http://[user:pass@]host:port
 */
export function parseProxyAddress(serverStr: string | undefined): ProxyConfig | null {
  if (!serverStr) return null;
  serverStr = serverStr.trim();

  if (serverStr.startsWith('socks://') || serverStr.startsWith('socks5://')) {
    const url = new URL(serverStr.replace(/^socks:\/\//, 'socks5://'));
    return {
      type: 'socks5',
      host: url.hostname,
      port: parseInt(url.port) || 1080,
      username: url.username ? decodeURIComponent(url.username) : '',
      password: url.password ? decodeURIComponent(url.password) : '',
    };
  }

  if (serverStr.startsWith('http://') || serverStr.startsWith('https://')) {
    const url = new URL(serverStr);
    return {
      type: 'http',
      host: url.hostname,
      port: parseInt(url.port) || (serverStr.startsWith('https://') ? 443 : 80),
      username: url.username ? decodeURIComponent(url.username) : '',
      password: url.password ? decodeURIComponent(url.password) : '',
    };
  }

  // IPv6: [host]:port
  if (serverStr.startsWith('[')) {
    const closeBracket = serverStr.indexOf(']');
    if (closeBracket > 0) {
      const host = serverStr.substring(1, closeBracket);
      const rest = serverStr.substring(closeBracket + 1);
      if (rest.startsWith(':')) {
        const port = parseInt(rest.substring(1), 10);
        if (!isNaN(port) && port > 0 && port <= 65535) {
          return { type: 'direct', host, port };
        }
      }
      return { type: 'direct', host, port: 443 };
    }
  }

  const lastColon = serverStr.lastIndexOf(':');
  if (lastColon > 0) {
    const host = serverStr.substring(0, lastColon);
    const port = parseInt(serverStr.substring(lastColon + 1), 10);
    if (!isNaN(port) && port > 0 && port <= 65535) {
      return { type: 'direct', host, port };
    }
  }

  return { type: 'direct', host: serverStr, port: 443 };
}

async function connectSocks5(
  proxy: ProxyConfig,
  targetHost: string,
  targetPort: number,
  initialData: Uint8Array,
): Promise<Socket> {
  const socket = connect({ hostname: proxy.host, port: proxy.port });
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  try {
    const authMethods =
      proxy.username && proxy.password
        ? new Uint8Array([0x05, 0x02, 0x00, 0x02])
        : new Uint8Array([0x05, 0x01, 0x00]);
    await writer.write(authMethods);
    const methodResp = await reader.read();
    if (methodResp.done || methodResp.value.byteLength < 2) {
      throw new Error('S5 method selection failed');
    }
    const selected = new Uint8Array(methodResp.value)[1];
    if (selected === 0x02) {
      const user = new TextEncoder().encode(proxy.username ?? '');
      const pass = new TextEncoder().encode(proxy.password ?? '');
      const auth = new Uint8Array(3 + user.length + pass.length);
      auth[0] = 0x01;
      auth[1] = user.length;
      auth.set(user, 2);
      auth[2 + user.length] = pass.length;
      auth.set(pass, 3 + user.length);
      await writer.write(auth);
      const authResp = await reader.read();
      if (authResp.done || new Uint8Array(authResp.value)[1] !== 0x00) {
        throw new Error('S5 authentication failed');
      }
    } else if (selected !== 0x00) {
      throw new Error(`S5 unsupported auth method: ${selected}`);
    }

    const hostBytes = new TextEncoder().encode(targetHost);
    const conn = new Uint8Array(7 + hostBytes.length);
    conn[0] = 0x05;
    conn[1] = 0x01;
    conn[2] = 0x00;
    conn[3] = 0x03;
    conn[4] = hostBytes.length;
    conn.set(hostBytes, 5);
    new DataView(conn.buffer).setUint16(5 + hostBytes.length, targetPort, false);
    await writer.write(conn);
    const connResp = await reader.read();
    if (connResp.done || new Uint8Array(connResp.value)[1] !== 0x00) {
      throw new Error('S5 connection failed');
    }
    await writer.write(initialData);
    writer.releaseLock();
    reader.releaseLock();
    return socket;
  } catch (e) {
    writer.releaseLock();
    reader.releaseLock();
    throw e;
  }
}

async function connectHttp(
  proxy: ProxyConfig,
  targetHost: string,
  targetPort: number,
  initialData: Uint8Array,
): Promise<Socket> {
  let socket = connect({ hostname: proxy.host, port: proxy.port });
  // HTTPS 代理：先建立明文 TCP，再升级为 TLS
  if (proxy.type === 'https') {
    socket = socket.startTls({ expectedServerHostname: proxy.host });
  }
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  try {
    let req = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n`;
    req += `Host: ${targetHost}:${targetPort}\r\n`;
    if (proxy.username && proxy.password) {
      req += `Proxy-Authorization: Basic ${btoa(`${proxy.username}:${proxy.password}`)}\r\n`;
    }
    req += `User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n`;
    await writer.write(new TextEncoder().encode(req));

    let buf = new Uint8Array(0);
    let headerEnd = -1;
    let read = 0;
    while (headerEnd === -1 && read < 8192) {
      const { done, value } = await reader.read();
      if (done) throw new Error('Connection closed before HTTP response');
      const next = new Uint8Array(buf.length + value.length);
      next.set(buf);
      next.set(value, buf.length);
      buf = next;
      read = buf.length;
      for (let i = 0; i < buf.length - 3; i++) {
        if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) {
          headerEnd = i + 4;
          break;
        }
      }
    }
    if (headerEnd === -1) throw new Error('Invalid HTTP response');
    const status = new TextDecoder().decode(buf.slice(0, headerEnd)).split('\r\n')[0];
    const m = status.match(/HTTP\/\d\.\d\s+(\d+)/);
    if (!m || parseInt(m[1]) < 200 || parseInt(m[1]) >= 300) {
      throw new Error(`Connection failed: ${status}`);
    }
    await writer.write(initialData);
    writer.releaseLock();
    reader.releaseLock();
    return socket;
  } catch (e) {
    try {
      writer.releaseLock();
    } catch {
      /* ignore */
    }
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
    try {
      socket.close();
    } catch {
      /* ignore */
    }
    throw e;
  }
}

/**
 * 通过直连 / SOCKS5 / HTTP 代理建立到目标地址的 TCP 连接。
 */
async function connectToTarget(
  proxy: ProxyConfig,
  host: string,
  port: number,
  initialData: Uint8Array,
): Promise<Socket> {
  if (proxy.type === 'socks5') return connectSocks5(proxy, host, port, initialData);
  if (proxy.type === 'http' || proxy.type === 'https')
    return connectHttp(proxy, host, port, initialData);
  const remote = connect({ hostname: proxy.host, port: proxy.port });
  const w = remote.writable.getWriter();
  await w.write(initialData);
  w.releaseLock();
  return remote;
}

/**
 * 将远端 TCP 流量回传给 WebSocket 客户端。
 */
function connectStreams(
  remoteSocket: Socket,
  webSocket: WebSocket,
  headerData: Uint8Array | null,
): void {
  let header = headerData;
  remoteSocket.readable
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          if (webSocket.readyState !== WS_READY_STATE_OPEN) {
            throw new Error('ws.readyState is not open');
          }
          if (header) {
            const response = new Uint8Array(header.length + chunk.byteLength);
            response.set(header, 0);
            response.set(new Uint8Array(chunk), header.length);
            webSocket.send(response.buffer);
            header = null;
          } else {
            webSocket.send(chunk);
          }
        },
        abort() {},
      }),
    )
    .catch(() => {
      closeSocketQuietly(webSocket);
    });
}

interface SocketHolder {
  socket: Socket | null;
}

/**
 * 转发 Trojan TCP 流量。
 * - 未配置 PROXY_URL：直接出站连接目标。
 * - 已配置 PROXY_URL（socks5 / http / https）：经由该代理出站。
 * 两者互斥，不存在回退逻辑。
 * @param socketHolder 用于回存已建立的目标连接，使后续 chunk 直接转发而非重复解析 Trojan 头。
 */
export async function forwardTcp(
  host: string,
  port: number,
  rawData: Uint8Array,
  ws: WebSocket,
  proxyURL: string | undefined,
  socketHolder?: SocketHolder,
): Promise<void> {
  const proxyConfig = parseProxyAddress(proxyURL);

  // 仅当配置了显式代理方案（socks5 / http / https）时才走代理；
  // 未配置或仅填写了裸地址时一律直连目标。
  if (proxyConfig && (proxyConfig.type === 'socks5' || proxyConfig.type === 'http' || proxyConfig.type === 'https')) {
    const newSocket = await connectToTarget(proxyConfig, host, port, rawData);
    if (socketHolder) socketHolder.socket = newSocket;
    newSocket.closed.catch(() => {}).finally(() => closeSocketQuietly(ws));
    connectStreams(newSocket, ws, null);
  } else {
    const initial = await connectToTarget({ type: 'direct', host, port }, host, port, rawData);
    if (socketHolder) socketHolder.socket = initial;
    initial.closed.catch(() => {}).finally(() => closeSocketQuietly(ws));
    connectStreams(initial, ws, null);
  }
}

/**
 * 构造 Trojan UDP 响应报文:
 *   C(56) + CRLF + CMD(0x03) + ATYP(IPv4) + 8.8.8.8 + PORT(53) + CRLF + LENGTH(2) + CRLF + payload
 */
function buildTrojanUdpResponse(payload: Uint8Array, passwordHash: string): Uint8Array {
  const headerLen = 56 + 2 + 1 + 1 + 4 + 2 + 2 + 2 + 2; // = 72
  const out = new Uint8Array(headerLen + payload.byteLength);
  let offset = 0;

  const pw = new TextEncoder().encode(passwordHash);
  out.set(pw, offset);
  offset += 56;

  out[offset++] = 0x0d;
  out[offset++] = 0x0a;
  out[offset++] = 0x03; // CMD = UDP ASSOCIATE
  out[offset++] = 0x01; // ATYP = IPv4
  out[offset++] = 8;
  out[offset++] = 8;
  out[offset++] = 8;
  out[offset++] = 8;
  new DataView(out.buffer).setUint16(offset, DNS_TCP_PORT, false);
  offset += 2;
  out[offset++] = 0x0d;
  out[offset++] = 0x0a;
  new DataView(out.buffer).setUint16(offset, payload.byteLength, false);
  offset += 2;
  out[offset++] = 0x0d;
  out[offset++] = 0x0a;
  out.set(payload, offset);
  return out;
}

/**
 * 转发 UDP(DNS) 流量：拦截客户端的 DNS 请求，通过 TCP 连接到 8.8.8.8:53
 * (DNS over TCP，需按 RFC 添加/剥离 2 字节长度前缀)，再把响应包装成
 * Trojan UDP 报文回传给客户端。
 */
export async function forwardUdpDns(
  udpChunk: Uint8Array,
  webSocket: WebSocket,
  password: string,
): Promise<void> {
  try {
    const passwordHash = await sha224(password);
    const tcpSocket = connect({ hostname: DNS_TCP_HOST, port: DNS_TCP_PORT });
    const writer = tcpSocket.writable.getWriter();

    // DNS over TCP: 发送前加 2 字节大端长度前缀
    const out = new Uint8Array(2 + udpChunk.byteLength);
    new DataView(out.buffer).setUint16(0, udpChunk.byteLength, false);
    out.set(udpChunk, 2);
    await writer.write(out);
    writer.releaseLock();

    const reader = tcpSocket.readable.getReader();
    let buf = new Uint8Array(0);
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const next = new Uint8Array(buf.length + value.length);
      next.set(buf);
      next.set(new Uint8Array(value), buf.length);
      buf = next;

      // 解析带 2 字节长度前缀的 DNS 响应帧
      while (buf.length >= 2) {
        const frameLen = (buf[0] << 8) | buf[1];
        if (buf.length < 2 + frameLen) break;
        const frame = buf.slice(2, 2 + frameLen);
        buf = buf.slice(2 + frameLen);
        if (webSocket.readyState === WS_READY_STATE_OPEN) {
          webSocket.send(buildTrojanUdpResponse(frame, passwordHash));
        }
      }
    }
  } catch {
    // ignore UDP forward errors
  }
}
