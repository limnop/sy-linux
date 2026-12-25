use crate::net;
use anyhow::{Result, bail, ensure};
use crossterm::{
    cursor::MoveTo,
    execute,
    style::{Color, ResetColor, SetBackgroundColor, SetForegroundColor},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use qrcodegen::{QrCode, QrCodeEcc};
use std::io::{self, IsTerminal, Write};
use sy_proto::Frame;

pub fn check_console() -> Result<()> {
    ensure!(
        io::stdout().is_terminal() && io::stdin().is_terminal(),
        "请在交互终端建圈，二维码不会输出到文件"
    );
    Ok(())
}

pub fn show_qr(uri: &str) -> Result<()> {
    let qr = QrCode::encode_text(uri, QrCodeEcc::Medium)
        .map_err(|_| anyhow::anyhow!("二维码生成失败"))?;
    let size = qr.size() + 8;
    loop {
        let (w, h) = terminal::size()?;
        if i32::from(w) > size && i32::from(h) >= (size + 1) / 2 + 3 {
            break;
        }
        println!(
            "请放大终端至至少 {} 列 × {} 行，按回车重试",
            size + 1,
            (size + 1) / 2 + 3
        );
        ensure!(io::stdin().read_line(&mut String::new())? > 0);
    }
    let mut out = io::stdout();
    execute!(
        out,
        EnterAlternateScreen,
        Clear(ClearType::All),
        MoveTo(0, 0)
    )?;
    let result = (|| -> Result<()> {
        for y in (0..size).step_by(2) {
            execute!(
                out,
                SetForegroundColor(Color::Rgb { r: 0, g: 0, b: 0 }),
                SetBackgroundColor(Color::Rgb {
                    r: 255,
                    g: 255,
                    b: 255
                })
            )?;
            for x in 0..size {
                let c = match (qr.get_module(x - 4, y - 4), qr.get_module(x - 4, y - 3)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    _ => ' ',
                };
                write!(out, "{c}")?;
            }
            execute!(out, ResetColor)?;
            writeln!(out)?;
        }
        write!(out, "Aegis 扫码保存后，按回车关闭（仅显示一次）")?;
        out.flush()?;
        io::stdin().read_line(&mut String::new())?;
        Ok(())
    })();
    execute!(out, ResetColor, Clear(ClearType::All), LeaveAlternateScreen)?;
    result
}

fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

pub async fn manage(args: &[String]) -> Result<()> {
    let action = match args.first().map(String::as_str) {
        Some("status") => 0,
        Some("delete") => 1,
        Some("cancel") => 2,
        _ => bail!("circle status|delete|cancel [HOST:PORT CIRCLE_NAME SHA256]"),
    };
    let (server, user, pin, device, token) = match &args[1..] {
        [] => local()?,
        [server, user, fp] => {
            let mut pin = [0; 32];
            hex::decode_to_slice(fp.replace(':', ""), &mut pin)?;
            (
                server.clone(),
                sy_proto::validate_username(user).map_err(anyhow::Error::msg)?,
                pin,
                sy_proto::random_bytes()?,
                None,
            )
        }
        _ => bail!("circle status|delete|cancel [HOST:PORT CIRCLE_NAME SHA256]"),
    };
    let mut confirmation = String::new();
    if action == 1 {
        println!(
            "即将注销 {server} 上的「{user}」。15 分钟后永久删除圈子及全部设备授权，本地历史保留。"
        );
        confirmation = ask("第一次确认，请重新输入圈子名：")?;
        ensure!(confirmation == user, "已中止");
        ensure!(
            ask("最终确认，输入 DELETE 发起注销：")? == "DELETE",
            "已中止"
        );
    }
    let code = if token.is_none() {
        Some(rpassword::prompt_password("Aegis 六位验证码：")?)
    } else {
        None
    };
    let (mut ws, _) = net::connect(&server, Some(pin)).await?;
    let nonce = net::hello(&mut ws, device).await?;
    let proof = match token {
        Some(token) => hex::encode(sy_proto::crypto::auth_response_v2(
            &token,
            &nonce,
            &device,
            &format!("circle/{action}/{user}"),
        )),
        None => code.unwrap(),
    };
    net::send(
        &mut ws,
        &Frame::CircleControl {
            username: user.clone(),
            action,
            proof,
            confirmation,
        },
    )
    .await?;
    match net::recv(&mut ws).await? {
        Frame::CircleStatus { remaining: 0 } => println!("「{user}」当前没有待执行的注销。"),
        Frame::CircleStatus { remaining } => println!(
            "「{user}」将在 {} 分 {} 秒后注销。到期前可用 circle cancel 撤销。",
            remaining / 60,
            remaining % 60
        ),
        Frame::AuthFail { reason } => bail!("{reason}"),
        _ => bail!("请检查服务端是否已升级"),
    }
    Ok(())
}
type Identity = (String, String, [u8; 32], [u8; 16], Option<[u8; 32]>);
fn local() -> Result<Identity> {
    let cfg = crate::config::Config::load()?;
    Ok((
        cfg.server.clone(),
        cfg.username.clone(),
        cfg.cert_pin()?,
        cfg.device_id()?,
        Some(crate::config::load_keys()?.auth_key),
    ))
}
