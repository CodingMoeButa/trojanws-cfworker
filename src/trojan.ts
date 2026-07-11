// Trojan 协议请求头解析
// 参考自 _worker.js 中的 parsetroHeader()，并补充 UDP(CMD=0x03) 解析
//
// Trojan TCP 请求格式:
//   +----+-----+---------+-----+----------+----+--+--+-----+----+
//   | C  | LEN | CRLF    | CMD | ATYP     | ADDR | PORT | CRLF | DATA |
//   +----+-----+---------+-----+----------+----+--+--+-----+----+
//   | 56 |     | 0x0d0a  |  1  | 1        | ... |  2   | 0x0d0a | ... |
//   +----+-----+---------+-----+----------+----+--+--+-----+----+
//
// Trojan UDP 请求格式 (CMD=0x03, 多一个 2 字节长度字段):
//   +----+-----+---------+-----+----------+----+--+--+-----+-------+-----+-----+------+
//   | C  | LEN | CRLF    | CMD | ATYP     | ADDR | PORT | CRLF | LENGTH| CRLF | DATA |
//   +----+-----+---------+-----+----------+----+--+--+-----+-------+-----+-----+------+
//   | 56 |     | 0x0d0a  |  3  | 1        | ... |  2   | 0x0d0a | 2 | 0x0d0a | ... |
//   +----+-----+---------+-----+----------+----+--+--+-----+-------+-----+-----+------+
//
//   C = SHA224(password) 的十六进制字符串(56 字节)
//   CMD = 0x01 (TCP CONNECT) / 0x03 (UDP ASSOCIATE)

import { sha224 } from './sha224';

export interface TrojanHeader {
  hasError: boolean;
  message?: string;
  isUDP?: boolean;
  addressType?: number;
  port?: number;
  hostname?: string;
  rawClientData?: ArrayBuffer;
}

export async function parseTrojanHeader(
  buffer: ArrayBuffer,
  passwordPlainText: string,
): Promise<TrojanHeader> {
  const sha224Password = await sha224(passwordPlainText);

  if (buffer.byteLength < 56) {
    return { hasError: true, message: 'invalid data' };
  }

  // 校验密码 (前 56 字节)
  const passwordBytes = new Uint8Array(buffer.slice(0, 56));
  const password = new TextDecoder().decode(passwordBytes);
  if (password !== sha224Password) {
    return { hasError: true, message: 'invalid password' };
  }

  // 校验 CRLF
  if (
    new Uint8Array(buffer.slice(56, 57))[0] !== 0x0d ||
    new Uint8Array(buffer.slice(57, 58))[0] !== 0x0a
  ) {
    return { hasError: true, message: 'invalid header format' };
  }

  const socks5DataBuffer = buffer.slice(58);
  if (socks5DataBuffer.byteLength < 6) {
    return { hasError: true, message: 'invalid S5 request data' };
  }

  const view = new DataView(socks5DataBuffer);
  const cmd = view.getUint8(0);
  const isUDP = cmd === 3;
  if (cmd !== 1 && cmd !== 3) {
    return { hasError: true, message: `unsupported command: ${cmd}` };
  }

  const atype = view.getUint8(1);
  let addressLength = 0;
  let addressIndex = 2;
  let address = '';

  switch (atype) {
    case 1: // IPv4
      addressLength = 4;
      address = new Uint8Array(
        socks5DataBuffer.slice(addressIndex, addressIndex + addressLength),
      ).join('.');
      break;
    case 3: // Domain
      addressLength = new Uint8Array(socks5DataBuffer.slice(addressIndex, addressIndex + 1))[0];
      addressIndex += 1;
      address = new TextDecoder().decode(
        socks5DataBuffer.slice(addressIndex, addressIndex + addressLength),
      );
      break;
    case 4: // IPv6
      addressLength = 16;
      {
        const dataView = new DataView(
          socks5DataBuffer.slice(addressIndex, addressIndex + addressLength),
        );
        const ipv6: string[] = [];
        for (let i = 0; i < 8; i++) {
          ipv6.push(dataView.getUint16(i * 2).toString(16));
        }
        address = ipv6.join(':');
      }
      break;
    default:
      return { hasError: true, message: `invalid addressType is ${atype}` };
  }

  if (!address) {
    return { hasError: true, message: `address is empty, addressType is ${atype}` };
  }

  const portIndex = addressIndex + addressLength;
  const portRemote = new DataView(
    socks5DataBuffer.slice(portIndex, portIndex + 2),
  ).getUint16(0);

  // 校验 port 之后的 CRLF
  if (
    new Uint8Array(socks5DataBuffer.slice(portIndex + 2, portIndex + 3))[0] !== 0x0d ||
    new Uint8Array(socks5DataBuffer.slice(portIndex + 3, portIndex + 4))[0] !== 0x0a
  ) {
    return { hasError: true, message: 'invalid header format (after port)' };
  }

  let rawClientData: ArrayBuffer;
  if (isUDP) {
    // UDP: CRLF 之后是 2 字节长度 + CRLF + DATA
    const lengthIndex = portIndex + 4;
    if (socks5DataBuffer.byteLength < lengthIndex + 4) {
      return { hasError: true, message: 'invalid UDP request data' };
    }
    const udpLength = new DataView(
      socks5DataBuffer.slice(lengthIndex, lengthIndex + 2),
    ).getUint16(0);
    if (
      new Uint8Array(socks5DataBuffer.slice(lengthIndex + 2, lengthIndex + 3))[0] !== 0x0d ||
      new Uint8Array(socks5DataBuffer.slice(lengthIndex + 3, lengthIndex + 4))[0] !== 0x0a
    ) {
      return { hasError: true, message: 'invalid UDP length format' };
    }
    rawClientData = socks5DataBuffer.slice(lengthIndex + 4);
    if (rawClientData.byteLength !== udpLength) {
      return { hasError: true, message: 'UDP payload length mismatch' };
    }
  } else {
    // TCP: CRLF 之后直接是 DATA
    rawClientData = socks5DataBuffer.slice(portIndex + 4);
  }

  return {
    hasError: false,
    isUDP,
    addressType: atype,
    port: portRemote,
    hostname: address,
    rawClientData,
  };
}
