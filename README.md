# SMSGate Go

[SMSGate](https://github.com/Lihuanghe/SMSGate/tree/1a819fc0b7aad4c3fa017e45633431be57d64580) 的 Go 重写，采用 Apache-2.0 许可。

支持 CMPP 2.0/3.0、SMPP 3.4、SGIP 1.2 和 SMGP 3.0。客户端和服务端共用一套短信与回执接口。支持混合监听、鉴权、心跳、断线重连、请求窗口、长短信、闪信、WAP Push 和 MMS 通知。

```sh
go get github.com/freeng/sms-gate-go
```

需要 Go 1.23 或更高版本。

```go
import gate "github.com/freeng/sms-gate-go"

// 在业务函数内，ctx 控制会话生命周期。
client := gate.Client{
    Protocol: gate.CMPP30,
    Address:  gatewayAddress,
    Account:  gate.Account{User: username, Password: password},
    Session:  gate.SessionConfig{Handler: onMessage},
}
session, err := client.Dial(ctx)
if err != nil {
    return err
}
defer session.Close()

results, err := session.SendText(ctx, gate.Message{
    Kind: gate.Submit, From: serviceNumber, To: []string{phone},
    Provider: username, RegisteredDelivery: 1,
    Billing: gate.Billing{UserType: 2, FeeType: "01", FeeCode: "000000"},
}, "短信内容", gate.TextOptions{})
// results 中每项对应一个分片，包含网关返回的消息 ID。
```

- 服务端由 `Server.Serve` 接管监听器，通过 `Lookup` 选择账号。开启 `Mixed` 可自动识别协议。SGIP 下发和回执走两条独立的连接。
- `Handler` 为每个入站报文返回应答。CMPP、SMPP 和 SMGP 的下发成功应答需要业务提供消息 ID。CMPP 和 SMGP ID 使用报文原始字节的十六进制表示，SMPP 使用字符串，SGIP 使用序列号。
- 收到分片时用 `Session.Assemble` 合并，再用 `Protocol.DecodeText` 解码。跨连接合并可给 `Assemble` 传入共享的 `SegmentStore` 和账号命名空间。
- 使用 `Client.Run` 管理重连，使用 `OverloadRetries` 开启对端明确拒绝后的超速重试。业务可通过 `DialContext` 和自定义监听器接入代理或 TLS。
- `Session.Request` 和 `HandlePDU` 支持额外的协议命令。库提供 CMPP Query/Cancel 和 SGIP Trace 编解码。
