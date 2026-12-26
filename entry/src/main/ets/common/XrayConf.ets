import { ServerConfig } from '../model/ServerConfig';
import { RoutingOptions } from '../model/ProxyOptions';
import { usesSingboxKernel, buildVpnSingboxConfig, buildTestSingboxConfig, VPN_SINGBOX_PORT, TEST_SINGBOX_PORT } from './SingboxConf';

// ---------- TCP 调优 ----------
// 跨境链路 RTT 通常 150~300ms 且有丢包，cubic 在这种链路上吞吐会断崖式下跌；
// bbr 按带宽时延积建模，实测同一线路可高出数倍。
// 风险：tcpcongestion 走 setsockopt(TCP_CONGESTION)，内核不支持时出站会直接连不上，
// 出现这种情况把 TCP_CONGESTION 改为 '' 即可回落到系统默认（cubic）。
const TCP_CONGESTION: string = 'bbr';
// TCP Fast Open：省掉一次握手往返，建连频繁的场景（网页、短视频）收益最直接。
const TCP_FAST_OPEN: boolean = true;
// 重传超时上限（毫秒）。丢包链路上让坏连接更快暴露，而不是吊着占资源。
const TCP_USER_TIMEOUT: number = 10000;
// 最大段大小，0 表示不设置。仅在遇到 PMTU 黑洞（大包全丢、小包能通）时改为 1440 之类的值。
const TCP_MAX_SEG: number = 0;
// QUIC（UDP 443）走代理时没有 TCP 那样的拥塞与重传优化，跨境常见 1~3Mbps；
// 拦掉后浏览器/客户端回落到 TCP，视频与网页起速会明显变好。
// 副作用：真正依赖 QUIC 的应用（部分游戏、YouTube 的 QUIC 模式）会改用 TCP，功能不受影响。
const BLOCK_QUIC_UDP443: boolean = true;
// hy2/QUIC 的 NAT 保活间隔（秒，2~60）。移动网络 NAT 映射空闲后会失效，
// 失效后连接不会立刻报错，而是表现为“速度慢慢降到 0 / 卡住”，保活可显著减少这种断流。
const QUIC_KEEPALIVE: number = 15;
// QUIC 流控接收窗口（字节），0 表示不设置。窗口 / RTT 就是单流吞吐上限，
// 高 RTT 链路（200ms）下默认窗口会成为瓶颈；不确定服务端行为时保持 0。
const QUIC_STREAM_WINDOW: number = 0;

// 链路策略（秒）。官方默认：handshake 60 / connIdle 300 / uplinkOnly 1 / downlinkOnly 1。
// downlinkOnly 是“上行关闭后等多久断开”，慢速大文件下载时客户端发完请求就 half-close，
// 这个值太小会直接把没下完的连接掐断，所以放得比默认宽。
const LINK_HANDSHAKE: number = 30;
const LINK_CONN_IDLE: number = 300;
const LINK_UPLINK_ONLY: number = 30;
const LINK_DOWNLINK_ONLY: number = 60;

function q(s: string): string {
  let r = s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return '"' + r + '"';
}

export class ConfigPair {
  xrayConfig: string = '';
  singboxConfig: string = '';
}

export function buildSocksProxyOutbound(addr: string, port: number): string {
  let server = '{' + q('address') + ':' + q(addr) + ',' + q('port') + ':' + port.toString() + '}';
  return '{' + q('protocol') + ':' + q('socks') + ',' + q('settings') + ':{' + q('servers') + ':[' + server + ']}'
    + ',' + q('tag') + ':' + q('proxy') + '}';
}

function alpnArray(alpn: string): string {
  if (alpn.length === 0) {
    return '';
  }
  let items: string[] = [];
  let raw = alpn.split(',');
  for (let i = 0; i < raw.length; i++) {
    let t = raw[i].trim();
    if (t.length > 0) {
      items.push(q(t));
    }
  }
  return items.length > 0 ? ('[' + items.join(',') + ']') : '';
}

function buildSockopt(): string {
  let parts: string[] = [];
  parts.push(q('tcpKeepAliveIdle') + ':60');
  parts.push(q('tcpKeepAliveInterval') + ':15');
  if (TCP_FAST_OPEN) {
    parts.push(q('tcpFastOpen') + ':true');
  }
  if (TCP_USER_TIMEOUT > 0) {
    parts.push(q('tcpUserTimeout') + ':' + TCP_USER_TIMEOUT.toString());
  }
  if (TCP_CONGESTION.length > 0) {
    parts.push(q('tcpcongestion') + ':' + q(TCP_CONGESTION));
  }
  if (TCP_MAX_SEG > 0) {
    parts.push(q('tcpMaxSeg') + ':' + TCP_MAX_SEG.toString());
  }
  return '{' + parts.join(',') + '}';
}

function buildStreamSettings(s: ServerConfig): string {
  let net = s.network.length > 0 ? s.network : 'tcp';
  let parts: string[] = [];
  parts.push(q('network') + ':' + q(net));

  if (net === 'ws') {
    let ws = '{';
    ws += q('path') + ':' + q(s.path.length > 0 ? s.path : '/');
    if (s.host.length > 0) {
      ws += ',' + q('headers') + ':{' + q('Host') + ':' + q(s.host) + '}';
    }
    ws += '}';
    parts.push(q('wsSettings') + ':' + ws);
  } else if (net === 'grpc') {
    parts.push(q('grpcSettings') + ':{' + q('serviceName') + ':' + q(s.path) + '}');
  } else if (net === 'httpupgrade') {
    let hu = '{' + q('path') + ':' + q(s.path.length > 0 ? s.path : '/');
    if (s.host.length > 0) {
      hu += ',' + q('host') + ':' + q(s.host);
    }
    hu += '}';
    parts.push(q('httpupgradeSettings') + ':' + hu);
  } else if (net === 'xhttp') {
    let xh = '{' + q('path') + ':' + q(s.path.length > 0 ? s.path : '/');
    if (s.host.length > 0) {
      xh += ',' + q('host') + ':' + q(s.host);
    }
    xh += '}';
    parts.push(q('xhttpSettings') + ':' + xh);
  } else if (net === 'kcp') {
    let ks = '{' + q('header') + ':{' + q('type') + ':'
      + q(s.headerType.length > 0 ? s.headerType : 'none') + '}';
    if (s.seed.length > 0) {
      ks += ',' + q('seed') + ':' + q(s.seed);
    }
    ks += '}';
    parts.push(q('kcpSettings') + ':' + ks);
  } else if (net === 'tcp') {
    if (s.headerType.length > 0 && s.headerType !== 'none') {
      parts.push(q('tcpSettings') + ':{' + q('header') + ':{' + q('type') + ':' + q(s.headerType) + '}}');
    }
  }

  let alpn = alpnArray(s.alpn);

  if (s.security === 'reality') {
    let rs = '{';
    rs += q('serverName') + ':' + q(s.sni);
    rs += ',' + q('fingerprint') + ':' + q(s.fp.length > 0 ? s.fp : 'chrome');
    rs += ',' + q('publicKey') + ':' + q(s.pbk);
    rs += ',' + q('shortId') + ':' + q(s.sid);
    rs += ',' + q('spiderX') + ':' + q(s.spx);
    rs += ',' + q('mldsa65Verify') + ':' + q(s.mldsa65V);
    // REALITY 客户端不使用 alpn 字段（ALPN 由 fingerprint 的 uTLS 模板决定），此处不输出
    rs += '}';
    parts.push(q('security') + ':' + q('reality'));
    parts.push(q('realitySettings') + ':' + rs);
  } else if (s.security === 'tls') {
    let ts = '{';
    ts += q('serverName') + ':' + q(s.sni);
    if (s.fp.length > 0) {
      ts += ',' + q('fingerprint') + ':' + q(s.fp);
    }
    if (alpn.length > 0) {
      ts += ',' + q('alpn') + ':' + alpn;
    }
    ts += '}';
    parts.push(q('security') + ':' + q('tls'));
    parts.push(q('tlsSettings') + ':' + ts);
  }

  parts.push(q('sockopt') + ':' + buildSockopt());

  return '{' + parts.join(',') + '}';
}

function buildQuicParams(): string {
  let parts: string[] = [];
  if (QUIC_KEEPALIVE > 0) {
    parts.push(q('keepAlivePeriod') + ':' + QUIC_KEEPALIVE.toString());
  }
  if (QUIC_STREAM_WINDOW > 0) {
    parts.push(q('initStreamReceiveWindow') + ':' + QUIC_STREAM_WINDOW.toString());
    parts.push(q('maxStreamReceiveWindow') + ':' + QUIC_STREAM_WINDOW.toString());
  }
  return parts.length > 0 ? ('{' + parts.join(',') + '}') : '';
}

function buildHysteriaStreamSettings(s: ServerConfig): string {
  let parts: string[] = [];
  parts.push(q('network') + ':' + q('hysteria'));
  parts.push(q('security') + ':' + q('tls'));
  let ts = '{' + q('serverName') + ':' + q(s.sni)
    + ',' + q('alpn') + ':' + alpnArray(s.alpn.length > 0 ? s.alpn : 'h3') + '}';
  parts.push(q('tlsSettings') + ':' + ts);
  parts.push(q('hysteriaSettings') + ':{' + q('version') + ':2,' + q('auth') + ':' + q(s.password)
    + ',' + q('udpIdleTimeout') + ':60}');
  let masks: string[] = [];
  if (s.obfs.length > 0) {
    masks.push('{' + q('type') + ':' + q('salamander') + ',' + q('settings') + ':{'
      + q('password') + ':' + q(s.obfsPassword) + '}}');
  }
  if (s.ports.length > 0) {
    masks.push('{' + q('type') + ':' + q('udphop') + ',' + q('settings') + ':{'
      + q('mode') + ':' + q('intervallocal,intervalremote') + ',' + q('interval') + ':30,'
      + q('remotePorts') + ':' + q(s.ports) + '}}');
  }
  // hy2 走 QUIC，TCP sockopt 对它无效，真正能调的是 finalmask.quicParams
  let qp = buildQuicParams();
  if (masks.length > 0 || qp.length > 0) {
    let segs: string[] = [];
    if (masks.length > 0) {
      segs.push(q('udp') + ':[' + masks.join(',') + ']');
    }
    if (qp.length > 0) {
      segs.push(q('quicParams') + ':' + qp);
    }
    parts.push(q('finalmask') + ':{' + segs.join(',') + '}');
  }
  return '{' + parts.join(',') + '}';
}

function buildProxyOutbound(s: ServerConfig): string {
  let stream = buildStreamSettings(s);
  let body = '';
  if (s.protocol === 'vless') {
    let user = '{' + q('id') + ':' + q(s.uuid) + ',' + q('encryption') + ':' + q('none');
    if (s.flow.length > 0) {
      user += ',' + q('flow') + ':' + q(s.flow);
    }
    user += '}';
    let vnext = '{' + q('address') + ':' + q(s.address) + ',' + q('port') + ':' + s.port.toString() + ',' + q('users') + ':[' + user + ']}';
    body = '{' + q('protocol') + ':' + q('vless') + ',' + q('settings') + ':{' + q('vnext') + ':[' + vnext + ']},' + q('streamSettings') + ':' + stream + '}';
  } else if (s.protocol === 'vmess') {
    let user = '{' + q('id') + ':' + q(s.uuid) + ',' + q('alterId') + ':' + s.alterId.toString()
      + ',' + q('security') + ':' + q(s.scy.length > 0 ? s.scy : 'auto') + '}';
    let vnext = '{' + q('address') + ':' + q(s.address) + ',' + q('port') + ':' + s.port.toString() + ',' + q('users') + ':[' + user + ']}';
    body = '{' + q('protocol') + ':' + q('vmess') + ',' + q('settings') + ':{' + q('vnext') + ':[' + vnext + ']},' + q('streamSettings') + ':' + stream + '}';
  } else if (s.protocol === 'trojan') {
    let server = '{' + q('address') + ':' + q(s.address) + ',' + q('port') + ':' + s.port.toString() + ',' + q('password') + ':' + q(s.password) + '}';
    body = '{' + q('protocol') + ':' + q('trojan') + ',' + q('settings') + ':{' + q('servers') + ':[' + server + ']},' + q('streamSettings') + ':' + stream + '}';
  } else if (s.protocol === 'shadowsocks') {
    let server = '{' + q('address') + ':' + q(s.address) + ',' + q('port') + ':' + s.port.toString() + ',' + q('method') + ':' + q(s.method) + ',' + q('password') + ':' + q(s.password) + '}';
    // SS 出站同样支持 TLS/传输层配置，原来在这里丢失了 streamSettings
    body = '{' + q('protocol') + ':' + q('shadowsocks') + ',' + q('settings') + ':{' + q('servers') + ':[' + server + ']}'
      + ',' + q('streamSettings') + ':' + stream + '}';
  } else if (s.protocol === 'http' || s.protocol === 'socks') {
    let server = '{' + q('address') + ':' + q(s.address) + ',' + q('port') + ':' + s.port.toString();
    if (s.username.length > 0 || s.password.length > 0) {
      server += ',' + q('users') + ':[{' + q('user') + ':' + q(s.username) + ',' + q('pass') + ':' + q(s.password) + '}]';
    }
    server += '}';
    body = '{' + q('protocol') + ':' + q(s.protocol) + ',' + q('settings') + ':{' + q('servers') + ':[' + server + ']}'
      + ',' + q('streamSettings') + ':' + stream + '}';
  } else if (s.protocol === 'hy2') {
    let settings = '{' + q('version') + ':2,' + q('address') + ':' + q(s.address) + ','
      + q('port') + ':' + s.port.toString() + '}';
    body = '{' + q('protocol') + ':' + q('hysteria') + ',' + q('settings') + ':' + settings
      + ',' + q('streamSettings') + ':' + buildHysteriaStreamSettings(s) + '}';
  } else {
    body = '{' + q('protocol') + ':' + q('freedom') + '}';
  }
  return body.substring(0, body.length - 1) + ',' + q('tag') + ':' + q('proxy') + '}';
}

const TUN_INBOUND: string = '{"tag":"tun-in","protocol":"tun","settings":{"name":"vpn-tun","mtu":1500,"userLevel":0}'
  + ',"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}';
const LOCAL_PROXY_INBOUND: string = '{"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":10809,"settings":{"auth":"noauth"}}';
// 直连出站同样吃 TCP 调优（bbr/TFO/保活）：国内直连流量占比不低，之前只有代理出站有 sockopt
const DIRECT_OUTBOUND: string = '{"protocol":"freedom","tag":"direct","streamSettings":{"sockopt":'
  + buildSockopt() + '}}';
const BLOCK_OUTBOUND: string = '{"protocol":"blackhole","tag":"block"}';
const DNS_OUT_OUTBOUND: string = '{"protocol":"dns","tag":"dns-out"}';

// ---------- DNS ----------
// 设计目标：大陆域名用国内加密 DNS 解析（直连），其余域名用境外加密 DNS 经代理解析（不回落到明文），
// 代理服务器域名用国内加密 DNS 做引导，避免“解析代理域名需要先连上代理”的死锁与元数据泄漏。
const CN_DOH: string = 'https://223.5.5.5/dns-query';      // 阿里 DoH，地址为 IP 形式，无自举回环
const GLOBAL_DOHS: string[] = [
  'https://1.1.1.1/dns-query',
  'https://8.8.8.8/dns-query'
];

function isIpLiteral(host: string): boolean {
  if (host.length === 0) {
    return false;
  }
  if (host.indexOf(':') >= 0) {
    return true;
  }
  for (let i = 0; i < host.length; i++) {
    let c = host.charAt(i);
    if (c !== '.' && (c < '0' || c > '9')) {
      return false;
    }
  }
  return true;
}

function buildDnsSection(proxyHost: string): string {
  let cnDomains: string[] = [];
  if (proxyHost.length > 0 && !isIpLiteral(proxyHost)) {
    cnDomains.push(q('domain:' + proxyHost));
  }
  cnDomains.push(q('geosite:cn'));
  cnDomains.push(q('geosite:geolocation-cn'));
  cnDomains.push(q('domain:cn'));

  let servers: string[] = [];
  // 命中上述域名的查询只走国内加密 DNS，且不参与 fallback
  servers.push('{' + q('address') + ':' + q(CN_DOH)
    + ',' + q('domains') + ':[' + cnDomains.join(',') + ']'
    + ',' + q('skipFallback') + ':true}');
  // 无 domains 的服务器组成兜底列表：境外 DoH，经代理出去，天然抗污染且不向 ISP 暴露查询内容
  for (let i = 0; i < GLOBAL_DOHS.length; i++) {
    servers.push('{' + q('address') + ':' + q(GLOBAL_DOHS[i]) + '}');
  }
  return '[' + servers.join(',') + ']';
}

function buildDnsConfig(proxyHost: string): string {
  return '{' + q('servers') + ':' + buildDnsSection(proxyHost)
    + ',' + q('queryStrategy') + ':' + q('UseIPv4')
    + '}';
}

// 域名列表统一转换：空项剔除，避免生成空数组导致核心解析失败
function toDomainRule(raw: string): string {
  let t = raw.trim();
  if (t.length === 0) {
    return '';
  }
  if (t.startsWith('geosite:') || t.startsWith('domain:') || t.startsWith('full:')
    || t.startsWith('regexp:') || t.startsWith('keyword:') || t.startsWith('ext:')) {
    return q(t);
  }
  return q('domain:' + t);
}

function domainList(items: string[]): string {
  let out: string[] = [];
  for (let i = 0; i < items.length; i++) {
    let d = toDomainRule(items[i]);
    if (d.length > 0) {
      out.push(d);
    }
  }
  return '[' + out.join(',') + ']';
}

// ---------- 路由 ----------
// 顺序即优先级：DNS 兜底 -> 私有网段 -> 广告 -> 用户自定义代理 -> 用户自定义直连 -> 大陆直连 -> 兜底代理
function buildRouting(r: RoutingOptions): string {
  let rules: string[] = [];

  // 1) 任何明文 53 端口查询交给内置 DNS，杜绝应用绕过内置 DNS 直接明文查询
  rules.push('{"type":"field","port":53,"outboundTag":"dns-out"}');
  // 2) 国内加密 DNS 直连
  rules.push('{"type":"field","ip":["223.5.5.5","223.6.6.6"],"outboundTag":"direct"}');
  // 3) 境外加密 DNS 必须经代理，避免查询内容/SNI 暴露给本地网络
  rules.push('{"type":"field","ip":["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4"],"outboundTag":"proxy"}');
  // 4) QUIC（UDP 443）拦截，强制回落 TCP。放在私有网段之后，局域网内的 443/UDP 不受影响
  if (BLOCK_QUIC_UDP443) {
    rules.push('{"type":"field","network":"udp","port":443,"outboundTag":"block"}');
  }
  // 5) 局域网与私有地址直连
  rules.push('{"type":"field","ip":["geoip:private"],"outboundTag":"direct"}');

  if (r.blockAds) {
    rules.push('{"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"}');
  }

  // 6) 用户自定义“强制代理”必须排在 cn 直连之前，否则命中 geosite:cn 的域名会被直连吞掉
  if (r.proxyDomains.length > 0) {
    let pd = domainList(r.proxyDomains);
    if (pd.length > 2) {
      rules.push('{"type":"field","domain":' + pd + ',"outboundTag":"proxy"}');
    }
  }
  // 7) 用户自定义“强制直连”
  if (r.directDomains.length > 0) {
    let dd = domainList(r.directDomains);
    if (dd.length > 2) {
      rules.push('{"type":"field","domain":' + dd + ',"outboundTag":"direct"}');
    }
  }

  // 8) 大陆域名 / 大陆 IP 直连
  if (r.bypassCn) {
    rules.push('{"type":"field","domain":["geosite:cn","geosite:geolocation-cn","domain:cn"],"outboundTag":"direct"}');
    rules.push('{"type":"field","ip":["geoip:cn"],"outboundTag":"direct"}');
  }

  // 9) 显式兜底：其余全部走代理，不依赖 outbounds 的顺序
  rules.push('{"type":"field","network":"tcp,udp","outboundTag":"proxy"}');

  let strategy = r.domainStrategy.length > 0 ? r.domainStrategy : 'IPIfNonMatch';
  return '{"domainStrategy":' + q(strategy) + ',"rules":[' + rules.join(',') + ']}';
}

export function buildTestConfig(server: ServerConfig): string {
  // 测速同样受 bufferSize 影响：不带 policy 时 arm64 默认 4KB pipe 会把测速结果压到远低于真实带宽
  return '{' + q('policy') + ':' + LINK_POLICY
    + ',' + q('outbounds') + ':[' + buildProxyOutbound(server) + ']}';
}

export function buildTestConfigPair(server: ServerConfig, singboxListenPort: number = TEST_SINGBOX_PORT): ConfigPair {
  let pair = new ConfigPair();
  if (usesSingboxKernel(server)) {
    pair.xrayConfig = '{' + q('policy') + ':' + LINK_POLICY
      + ',' + q('outbounds') + ':['
      + buildSocksProxyOutbound('127.0.0.1', singboxListenPort) + ']}';
    pair.singboxConfig = buildTestSingboxConfig(server, singboxListenPort);
  } else {
    pair.xrayConfig = buildTestConfig(server);
  }
  return pair;
}

// bufferSize（KB）：每连接 pipe 缓冲。Xray 在 arm64 上的默认值只有 4KB（给低端设备省内存），
// 写端每填满 4KB 就阻塞等读端取走，高带宽下变成频繁的 goroutine 切换与短写，吞吐被严重压制；
// 桌面端默认是 512KB，这里对齐。代价是每条活跃连接最多多占 512KB 内存（按需增长，不是预分配）。
const LINK_BUFFER_SIZE: number = 512;

const LINK_POLICY: string = '{"levels":{"0":{'
  + q('handshake') + ':' + LINK_HANDSHAKE.toString() + ','
  + q('connIdle') + ':' + LINK_CONN_IDLE.toString() + ','
  + q('uplinkOnly') + ':' + LINK_UPLINK_ONLY.toString() + ','
  + q('downlinkOnly') + ':' + LINK_DOWNLINK_ONLY.toString() + ','
  + q('bufferSize') + ':' + LINK_BUFFER_SIZE.toString()
  + '}}}';

function buildVpnXrayConfig(proxyOutbound: string, logErrorPath: string, routing: RoutingOptions,
  proxyHost: string): string {
  let logCfg = '{' + q('loglevel') + ':' + q('error');
  if (logErrorPath.length > 0) {
    logCfg += ',' + q('error') + ':' + q(logErrorPath);
  }
  logCfg += '}';
  let outbounds = proxyOutbound + ',' + DIRECT_OUTBOUND + ',' + DNS_OUT_OUTBOUND;
  if (routing.blockAds || BLOCK_QUIC_UDP443) {
    outbounds += ',' + BLOCK_OUTBOUND;
  }
  return '{' + q('log') + ':' + logCfg
    + ',' + q('dns') + ':' + buildDnsConfig(proxyHost)
    + ',' + q('policy') + ':' + LINK_POLICY
    + ',' + q('inbounds') + ':[' + TUN_INBOUND + ',' + LOCAL_PROXY_INBOUND + ']'
    + ',' + q('outbounds') + ':[' + outbounds + ']'
    + ',' + q('routing') + ':' + buildRouting(routing)
    + '}';
}

export function buildXrayConfig(server: ServerConfig, logErrorPath: string, routing: RoutingOptions): string {
  return buildVpnXrayConfig(buildProxyOutbound(server), logErrorPath, routing, server.address);
}

export function buildVpnConfigPair(server: ServerConfig, logErrorPath: string, routing: RoutingOptions): ConfigPair {
  let pair = new ConfigPair();
  if (usesSingboxKernel(server)) {
    // socks 出站指向本机 sing-box，xray 侧无需解析服务端域名，不注入引导 DNS
    pair.xrayConfig = buildVpnXrayConfig(buildSocksProxyOutbound('127.0.0.1', VPN_SINGBOX_PORT),
      logErrorPath, routing, '');
    pair.singboxConfig = buildVpnSingboxConfig(server);
  } else {
    pair.xrayConfig = buildXrayConfig(server, logErrorPath, routing);
  }
  return pair;
}