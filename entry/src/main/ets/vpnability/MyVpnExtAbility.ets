import { VpnExtensionAbility, vpnExtension } from '@kit.NetworkKit';
import { Want, wantAgent, WantAgent } from '@kit.AbilityKit';
import { backgroundTaskManager } from '@kit.BackgroundTasksKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import testNapi from 'libentry.so';

const SELF_BUNDLE: string = 'com.xii.v2rayh';
const LOG_ROTATE_MAX: number = 262144;
const LOG_ROTATE_KEEP: number = 65536;
// 日志先攒在内存里，达到阈值或 1 秒后一次性落盘，避免每条日志都 open/write/close。
const LOG_FLUSH_BYTES: number = 8192;
const LOG_FLUSH_DELAY_MS: number = 1000;
// 发布版关闭 console 输出（hilog 是跨进程 IPC，频繁调用会拖慢启动与心跳线程）。
// 需要真机调试时改回 true；文件日志 vpn.log 不受影响。
const VERBOSE_LOG: boolean = false;
// TUN MTU：1400 -> 1500，同等流量包数量减少约 7%，降低 TUN 读写与用户态协议栈的每包开销。
// 前提：Native 侧（sing-box tun.mtu / xray TUN 配置）同步改为 1500，且协议栈做了 MSS clamp。
// 若个别网络下出现 UDP/QUIC 黑洞（网页能开、视频/游戏卡死），回退到 1400 再 A/B 对比。
const TUN_MTU: number = 1500;
const HEARTBEAT_INTERVAL_MS: number = 10000;

class PerAppFile {
  mode: string = 'all';
  bundles: string[] = [];
}

export default class MyVpnExtAbility extends VpnExtensionAbility {
  private vpnConnection: vpnExtension.VpnConnection | undefined = undefined;
  private filesDir: string = '';
  private logFile: string = '';
  private configFile: string = '';
  private singboxConfigFile: string = '';
  private perAppFile: string = '';
  private heartbeatFile: string = '';
  private heartbeatTimerId: number = -1;
  private heartbeatHandle: fs.File | undefined = undefined;
  private logHandle: fs.File | undefined = undefined;
  private logBuffer: string = '';
  private logFlushTimerId: number = -1;
  private logClosed: boolean = false;
  private singboxStarted: boolean = false;

  private log(msg: string): void {
    if (VERBOSE_LOG) {
      console.info('MyVpnExtAbility: ' + msg);
    }
    if (this.logFile.length === 0 || this.logClosed) {
      return;
    }
    this.logBuffer += msg + '\n';
    if (this.logBuffer.length >= LOG_FLUSH_BYTES) {
      this.flushLog();
    } else if (this.logFlushTimerId < 0) {
      // 只在有待写日志时挂一个一次性定时器，稳态运行期间不产生任何唤醒。
      this.logFlushTimerId = setTimeout(() => {
        this.logFlushTimerId = -1;
        this.flushLog();
      }, LOG_FLUSH_DELAY_MS);
    }
  }

  private flushLog(): void {
    if (this.logFlushTimerId >= 0) {
      clearTimeout(this.logFlushTimerId);
      this.logFlushTimerId = -1;
    }
    if (this.logBuffer.length === 0 || this.logFile.length === 0 || this.logClosed) {
      this.logBuffer = '';
      return;
    }
    const data: string = this.logBuffer;
    this.logBuffer = '';
    try {
      if (this.logHandle === undefined) {
        // 句柄常驻 APPEND 模式，后续每批日志只剩一次 writeSync。
        this.logHandle = fs.openSync(this.logFile,
          fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.APPEND);
      }
      fs.writeSync(this.logHandle.fd, data);
    } catch (e) {
      console.error('log write failed: ' + JSON.stringify(e));
      this.logHandle = undefined;
    }
  }

  private closeLog(): void {
    this.flushLog();
    this.logClosed = true;
    if (this.logHandle !== undefined) {
      try {
        fs.closeSync(this.logHandle);
      } catch (e) {
      }
      this.logHandle = undefined;
    }
  }

  // optional=true 时文件不存在视为正常（sing-box / per-app 配置），不打错误日志。
  private readConfigFile(path: string, optional: boolean): string {
    try {
      // readTextSync 在 Native 层完成读取+UTF-8 解码，省掉 ArkTS 侧
      // access/stat/open/read/close + ArrayBuffer + buffer.from().toString() 的多次拷贝。
      // length 不传时默认读整个文件（华为官方文档），所以连 statSync 都省了；
      // 空文件返回空串，文件不存在抛错走 catch，与原来行为一致。
      return fs.readTextSync(path);
    } catch (e) {
      if (!optional) {
        this.log('readConfigFile failed: ' + JSON.stringify(e));
      }
      return '';
    }
  }

  private rotateLog(): void {
    if (this.logFile.length === 0) {
      return;
    }
    try {
      const size: number = fs.statSync(this.logFile).size;
      if (size <= LOG_ROTATE_MAX) {
        return;
      }
      let keep: number = LOG_ROTATE_KEEP;
      let start: number = size - keep;
      if (start < 0) {
        start = 0;
        keep = size;
      }
      const src = fs.openSync(this.logFile, fs.OpenMode.READ_ONLY);
      const buf = new ArrayBuffer(keep);
      let n: number = 0;
      try {
        // readSync 不保证一次读满，循环补齐。
        while (n < keep) {
          const read: number = fs.readSync(src.fd, buf, { offset: start + n, length: keep - n });
          if (read <= 0) {
            break;
          }
          n += read;
        }
      } finally {
        fs.closeSync(src);
      }
      const out = fs.openSync(this.logFile,
        fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
      try {
        fs.writeSync(out.fd, '=== 日志过大，已自动截断 ===\n');
        if (n > 0) {
          // 直接写二进制尾部，不再做 UTF-8 解码/编码往返（也避免截断多字节字符时乱码扩散）。
          fs.writeSync(out.fd, n === keep ? buf : buf.slice(0, n));
        }
      } finally {
        fs.closeSync(out);
      }
    } catch (e) {
      // 日志文件不存在时 statSync 直接抛错，属于正常情况，静默即可。
      if (VERBOSE_LOG) {
        console.error('rotateLog failed: ' + JSON.stringify(e));
      }
    }
  }

  onCreate(want: Want): void {
    try {
      // 路径只拼一次并缓存，避免每次心跳/日志都重复访问 context 与字符串拼接。
      this.filesDir = this.context.filesDir;
      this.logFile = this.filesDir + '/vpn.log';
      this.configFile = this.filesDir + '/xray_config.json';
      this.singboxConfigFile = this.filesDir + '/singbox_config.json';
      this.perAppFile = this.filesDir + '/perapp.json';
      this.heartbeatFile = this.filesDir + '/heartbeat.txt';
    } catch (e) {
      this.filesDir = '';
      this.logFile = '';
    }
    this.rotateLog();
    this.log('=== onCreate ===');
    // 保活任务是异步的，不阻塞 VPN 建立；两者并行推进。
    this.startOwnKeepAliveTask();
    this.setupVpn();
  }

  private async startOwnKeepAliveTask(): Promise<void> {
    try {
      const wantAgentInfo: wantAgent.WantAgentInfo = {
        wants: [{
          bundleName: SELF_BUNDLE,
          abilityName: 'EntryAbility'
        }],
        operationType: wantAgent.OperationType.START_ABILITY,
        requestCode: 0
      };
      const agent: WantAgent = await wantAgent.getWantAgent(wantAgentInfo);
      await backgroundTaskManager.startBackgroundRunning(this.context,
        backgroundTaskManager.BackgroundMode.DATA_TRANSFER, agent);
      this.log('extension keep-alive task started');
    } catch (e) {
      this.log('extension keep-alive task not started: ' + JSON.stringify(e));
    }
  }

  onDestroy(): void {
    this.log('=== onDestroy ===');
    this.stopHeartbeat();
    testNapi.stopVpn();
    if (this.singboxStarted) {
      testNapi.stopSingbox();
      this.singboxStarted = false;
    }
    const conn = this.vpnConnection;
    this.vpnConnection = undefined;
    if (conn) {
      conn.destroy().then(() => {
        this.log('vpn destroy success');
        this.closeLog();
      }).catch((err: Error) => {
        this.log('vpn destroy failed: ' + JSON.stringify(err));
        this.closeLog();
      });
    } else {
      this.closeLog();
    }
  }

  private readPerApp(): PerAppFile {
    const p = new PerAppFile();
    const text: string = this.readConfigFile(this.perAppFile, true);
    if (text.length === 0) {
      return p;
    }
    try {
      const parsed = JSON.parse(text) as PerAppFile;
      p.mode = parsed.mode !== undefined ? parsed.mode : 'all';
      p.bundles = parsed.bundles !== undefined ? parsed.bundles : [];
    } catch (e) {
      this.log('readPerApp failed: ' + JSON.stringify(e));
    }
    return p;
  }

  private setupVpn(): void {
    const xrayConfig: string = this.readConfigFile(this.configFile, false);
    this.log('xray config length=' + xrayConfig.length.toString());
    if (xrayConfig.length === 0) {
      this.log('no xray config, abort');
      this.flushLog();
      return;
    }
    const singboxConfig: string = this.readConfigFile(this.singboxConfigFile, true);
    this.log('singbox config length=' + singboxConfig.length.toString());

    this.vpnConnection = vpnExtension.createVpnConnection(this.context);
    this.log('connection created');

    try {
      // 一次 TRUNC 打开即可清空旧错误日志，替代 unlink + create + close 三次文件操作。
      const f1 = fs.openSync(this.filesDir + '/xray_error.log',
        fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
      fs.closeSync(f1);
    } catch (e) {
      this.log('pre-create log failed: ' + JSON.stringify(e));
    }

    const config: vpnExtension.VpnConfig = {
      addresses: [
        {
          address: { address: '10.0.0.5', family: 1 },
          prefixLength: 24
        },
        {
          address: { address: 'fd00::5', family: 2 },
          prefixLength: 64
        }
      ],
      routes: [
        {
          interface: 'vpn-tun',
          destination: {
            address: { address: '0.0.0.0', family: 1 },
            prefixLength: 0
          },
          gateway: { address: '', family: 1 },
          hasGateway: false,
          isDefaultRoute: true
        },
        {
          interface: 'vpn-tun',
          destination: {
            address: { address: '::', family: 2 },
            prefixLength: 0
          },
          gateway: { address: '', family: 2 },
          hasGateway: false,
          isDefaultRoute: true
        }
      ],
      // 只下发 IPv4 DNS：AAAA 记录照样能通过 IPv4 DNS 查询返回；
      // 去掉 IPv6 DNS 可避免节点无 IPv6 出口时解析器先等 IPv6 DNS 超时、拖慢首包。
      // 更进一步的优化在内核配置里做：DNS hijack + fake-ip + 缓存，见配套说明。
      dnsAddresses: ['1.1.1.1', '8.8.8.8'],
      mtu: TUN_MTU,
      // 非阻塞 TUN fd，配合 Native 侧 epoll/事件驱动收发，避免读线程阻塞在空包上。
      isBlocking: false,
      isIPv4Accepted: true,
      isIPv6Accepted: true
    };

    const perApp: PerAppFile = this.readPerApp();
    // Map 去重 O(n)，替代 indexOf 的 O(n^2)（分应用列表上限可达 256 个）。
    const seen = new Map<string, boolean>();
    seen.set(SELF_BUNDLE, true);
    const bundles: string[] = [];
    for (let i = 0; i < perApp.bundles.length; i++) {
      const b: string = perApp.bundles[i];
      if (!seen.has(b)) {
        seen.set(b, true);
        bundles.push(b);
      }
    }
    if (perApp.mode === 'trust' && bundles.length > 0) {
      config.trustedApplications = bundles;
      this.log('per-app trust mode, apps=' + bundles.length.toString());
    } else {
      const blocked: string[] = [SELF_BUNDLE];
      if (perApp.mode === 'block') {
        for (let i = 0; i < bundles.length; i++) {
          blocked.push(bundles[i]);
        }
      }
      config.blockedApplications = blocked;
      this.log('per-app block mode, blocked=' + blocked.length.toString());
    }

    this.log('calling create(config)');
    this.vpnConnection.create(config).then((fd: number) => {
      this.log('vpn create success, fd=' + fd.toString());
      const conn = this.vpnConnection;
      if (conn) {
        if (conn.protectProcessNet !== undefined) {
          conn.protectProcessNet().then(() => {
            this.startKernel(fd, xrayConfig, singboxConfig);
          }).catch((err: Error) => {
            this.log('protectProcessNet failed: ' + JSON.stringify(err));
            this.startKernel(fd, xrayConfig, singboxConfig);
          });
        } else {
          this.startKernel(fd, xrayConfig, singboxConfig);
        }
      }
    }).catch((err: Error) => {
      this.log('vpn create failed: ' + JSON.stringify(err));
      this.flushLog();
    });
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.writeHeartbeat();
    this.heartbeatTimerId = setInterval(() => {
      this.writeHeartbeat();
    }, HEARTBEAT_INTERVAL_MS);
  }

  private writeHeartbeat(): void {
    try {
      if (this.heartbeatHandle === undefined) {
        this.heartbeatHandle = fs.openSync(this.heartbeatFile,
          fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
      }
      // 句柄常驻 + offset 0 原地覆写：每 10 秒只剩一次 writeSync，
      // 不再 open/trunc/write/close 四次文件操作。时间戳定长 13 位，不会残留旧内容。
      fs.writeSync(this.heartbeatHandle.fd, Date.now().toString(), { offset: 0 });
    } catch (e) {
      console.error('write heartbeat failed: ' + JSON.stringify(e));
      this.heartbeatHandle = undefined;
    }
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimerId >= 0) {
      clearInterval(this.heartbeatTimerId);
      this.heartbeatTimerId = -1;
    }
    if (this.heartbeatHandle !== undefined) {
      try {
        fs.closeSync(this.heartbeatHandle);
      } catch (e) {
      }
      this.heartbeatHandle = undefined;
    }
    try {
      fs.unlinkSync(this.heartbeatFile);
    } catch (e) {
      // 文件本就不存在时 unlink 抛错，属正常情况。
    }
  }

  private startKernel(fd: number, xrayConfig: string, singboxConfig: string): void {
    if (singboxConfig.length > 0) {
      const sbCode: number = testNapi.startSingbox(singboxConfig);
      if (sbCode !== 0) {
        // 只在失败时才跨 NAPI 取错误字符串，成功路径零额外开销；且只取一次。
        const sbErr: string = testNapi.getSingboxError();
        this.log('startSingbox code=' + sbCode.toString() + ' sbErr=' + sbErr);
        this.writeFatalError('sing-box 内核启动失败: ' + sbErr);
        this.abortVpnStart();
        return;
      }
      this.singboxStarted = true;
      this.log('startSingbox code=0');
    }
    const code: number = testNapi.startVpnTun(fd, xrayConfig, this.filesDir + '/geo');
    if (code === 0) {
      this.log('startVpnTun code=0');
      this.flushLog();
      this.startHeartbeat();
    } else {
      const lastErr: string = testNapi.getLastError();
      this.log('startVpnTun code=' + code.toString() + ' lastErr=' + lastErr);
      this.writeFatalError('xray 内核启动失败: ' + lastErr);
      // xray 失败时把已启动的 sing-box 一并停掉，避免端口/资源残留拖慢下一次启动。
      if (this.singboxStarted) {
        testNapi.stopSingbox();
        this.singboxStarted = false;
      }
      this.abortVpnStart();
    }
  }

  private writeFatalError(msg: string): void {
    try {
      const f = fs.openSync(this.filesDir + '/vpn_fatal.txt',
        fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
      try {
        fs.writeSync(f.fd, msg);
      } finally {
        fs.closeSync(f);
      }
    } catch (e) {
      console.error('write fatal error failed: ' + JSON.stringify(e));
    }
  }

  private abortVpnStart(): void {
    // 内核启动失败时立即销毁 TUN，避免系统流量长期被黑洞。
    // 先摘掉引用再 destroy，防止 onDestroy 重复销毁同一连接。
    const conn = this.vpnConnection;
    this.vpnConnection = undefined;
    if (conn) {
      this.log('kernel start failed, destroying tun');
      this.flushLog();
      conn.destroy().then(() => {
        this.log('vpn destroy success');
      }).catch((err: Error) => {
        this.log('vpn destroy failed: ' + JSON.stringify(err));
      });
    }
  }
}
