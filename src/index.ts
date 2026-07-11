// Trojan + WebSocket 服务端 (Cloudflare Workers)
// 参考项目根目录 _worker.js，提取纯 Trojan 协议实现并改写为 TypeScript。
//
// 配置:
//   - WS 路径: /p
//   - Trojan 密码: anonymous
//   - DNS 中继: 通过 TCP 连接 8.8.8.8:53 (见 proxy.ts)
//
// 可用环境变量覆盖默认值:
//   PASSWORD  - Trojan 密码
//   WS_PATH   - WebSocket 路径
//   PROXY_URL - 出站代理 (直连 / socks5 / http / https)

import { parseTrojanHeader } from './trojan';
import { forwardTcp, forwardUdpDns, closeSocketQuietly, type Socket } from './proxy';

const DEFAULT_WS_PATH = '/p';
const DEFAULT_PASSWORD = 'anonymous';

export interface Env {
  PASSWORD?: string;
  WS_PATH?: string;
  PROXY_URL?: string;
}

interface RemoteWrapper {
  socket: Socket | null;
  writer: WritableStreamDefaultWriter<Uint8Array> | null;
}

function base64ToArray(
  b64Str: string,
): { earlyData: ArrayBuffer | null; error: Error | null } {
  if (!b64Str) return { earlyData: null, error: null };
  try {
    const binary = atob(b64Str.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return { earlyData: bytes.buffer, error: null };
  } catch (error) {
    return { earlyData: null, error: error as Error };
  }
}

function makeReadableStream(
  socket: WebSocket,
  earlyDataHeader: string,
): ReadableStream {
  let cancelled = false;
  let closed = false;
  return new ReadableStream({
    start(controller) {
      socket.addEventListener('message', async (event: MessageEvent) => {
        if (cancelled || closed) return;
        let data: ArrayBuffer | Blob | string = event.data;
        if (data instanceof Blob) {
          data = await data.arrayBuffer();
          // Blob 解析是异步的，可能在等待期间流已关闭，需二次检查
          if (cancelled || closed) return;
        }
        // Trojan 协议只处理二进制帧；文本帧直接丢弃，避免下游按 ArrayBuffer 解析时出错
        if (typeof data === 'string') return;
        controller.enqueue(data);
      });
      socket.addEventListener('close', () => {
        closed = true;
        if (!cancelled) {
          closeSocketQuietly(socket);
          controller.close();
        }
      });
      socket.addEventListener('error', (err) => {
        closed = true;
        controller.error(err);
      });

      const { earlyData, error } = base64ToArray(earlyDataHeader);
      if (error) {
        Promise.resolve().then(() => controller.error(error));
      } else if (earlyData) {
        Promise.resolve().then(() => {
          if (!cancelled && !closed) controller.enqueue(earlyData);
        });
      }
    },
    cancel() {
      cancelled = true;
      closeSocketQuietly(socket);
    },
  });
}

async function handleTrojanRequest(request: Request, env: Env): Promise<Response> {
  const wsPath = env.WS_PATH || DEFAULT_WS_PATH;
  const password = env.PASSWORD || DEFAULT_PASSWORD;
  const proxyURL = env.PROXY_URL;

  const url = new URL(request.url);
  if (url.pathname !== wsPath) {
    return new Response('Not Found', { status: 404 });
  }

  const wsPair = new WebSocketPair();
  const client = wsPair[0];
  const server = wsPair[1];
  server.accept();
  server.binaryType = 'arraybuffer';

  const earlyData = request.headers.get('sec-websocket-protocol') || '';
  const readable = makeReadableStream(server, earlyData);
  const remoteConnWrapper: RemoteWrapper = { socket: null, writer: null };

  readable
    .pipeTo(
      new WritableStream({
        async write(chunk: ArrayBuffer) {
          // 已经建立到目标的连接，直接转发后续数据
          if (remoteConnWrapper.socket) {
            if (!remoteConnWrapper.writer) {
              remoteConnWrapper.writer = remoteConnWrapper.socket.writable.getWriter();
            }
            await remoteConnWrapper.writer.write(new Uint8Array(chunk));
            return;
          }

          const result = await parseTrojanHeader(chunk, password);
          if (result.hasError) {
            console.error('[trojan] parse error:', result.message);
            throw new Error(result.message || 'invalid trojan request');
          }

          const { hostname, port, rawClientData, isUDP } = result;

          if (isUDP) {
            // Worker 无法对外发送原始 UDP，仅支持把 DNS(53) 请求经 TCP 转发到 8.8.8.8:53。
            if (port === 53) {
              await forwardUdpDns(new Uint8Array(rawClientData!), server, password);
            } else {
              // 本项目不支持连接复用，此 WS 仅承载这一个 UDP 关联；
              // 直接抛错以终止管道并关闭整条 WS，让客户端立即感知该 UDP 被拒绝，且不会误伤其它流量。
              throw new Error('UDP is only supported for DNS (port 53)');
            }
            return;
          }

          await forwardTcp(
            hostname!,
            port!,
            new Uint8Array(rawClientData!),
            server,
            proxyURL,
            remoteConnWrapper,
          );
        },
      }),
    )
    .catch((error) => {
      // 连接关闭或解析失败
      console.error('[trojan] stream error:', error?.message || error);
    });

  return new Response(null, { status: 101, webSocket: client });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      if (
        request.headers.get('Upgrade') === 'websocket' &&
        request.headers.get('Connection')?.toLowerCase().includes('upgrade')
      ) {
        return await handleTrojanRequest(request, env);
      }
      return new Response('404 Not Found', {
        status: 404,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    } catch (error) {
      console.error('[fetch] error:', error instanceof Error ? error.message : error);
      return new Response('Internal Server Error', { status: 500 });
    }
  },
};
