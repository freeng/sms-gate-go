# SMSGate Go

面向短信网关的 Go 协议库，提供客户端、服务端及统一的短信与回执接口。

## 安装

需要 Go 1.23 或更高版本。

```sh
go get github.com/freeng/sms-gate-go
```

```go
import gate "github.com/freeng/sms-gate-go"
```

仓库目前为私有，拉取依赖的环境需要有 GitHub 读取权限。

## 支持

CMPP 2.0/3.0、SMPP 3.4、SGIP 1.2、SMGP 3.0。支持长短信、回执、混合协议监听及断线重连。

## 来源与许可

本项目以 Go 重写自 [Lihuanghe/SMSGate](https://github.com/Lihuanghe/SMSGate/tree/1a819fc0b7aad4c3fa017e45633431be57d64580)。原项目与本项目均采用 Apache-2.0 许可证，详见 [LICENSE](LICENSE)。
