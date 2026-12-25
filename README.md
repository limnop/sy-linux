# sy-linux
SyClip Linux 客户端：syd 守护进程（原生 Wayland 剪贴板、托盘）+ sy TUI。依赖 ../sy-proto。

在终端执行 `sy register HOST:PORT CIRCLE_NAME`，Aegis 扫码保存后回车关闭。使用 `sy circle status` 查询、`sy circle delete` 申请 15 分钟后注销、`sy circle cancel` 撤销。未加入圈子时追加 HOST:PORT CIRCLE_NAME SHA256 并输入 Aegis 码。注销不会删除本机历史。
