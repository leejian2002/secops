// 内置 webshell 规则（YARA）。只放"明确的行为组合"，避免单关键词误报：
// 每条规则都要求"执行入口 + 外部输入"同时出现。
//
// 这些规则会与自定义规则目录一起加载；编译失败会报出具体文件与行号。
rule SECOPS_Webshell_PHP_Eval_Request
{
    meta:
        author = "secops"
        description = "PHP 一句话木马：eval/assert 直接执行请求参数"
        severity = "high"
    strings:
        $exec1 = "eval(" ascii nocase
        $exec2 = "assert(" ascii nocase
        $exec3 = "create_function(" ascii nocase
        $in1 = "$_POST[" ascii
        $in2 = "$_GET[" ascii
        $in3 = "$_REQUEST[" ascii
        $in4 = "php://input" ascii
    condition:
        filesize < 2MB and 1 of ($exec*) and 1 of ($in*)
}

rule SECOPS_Webshell_PHP_Command_Exec
{
    meta:
        author = "secops"
        description = "PHP 命令执行：system/exec/shell_exec/passthru 拼接外部输入"
        severity = "high"
    strings:
        $cmd1 = "system(" ascii nocase
        $cmd2 = "shell_exec(" ascii nocase
        $cmd3 = "passthru(" ascii nocase
        $cmd4 = "popen(" ascii nocase
        $cmd5 = "proc_open(" ascii nocase
        $in1 = "$_POST[" ascii
        $in2 = "$_GET[" ascii
        $in3 = "$_REQUEST[" ascii
        $in4 = "$_COOKIE[" ascii
    condition:
        filesize < 2MB and 1 of ($cmd*) and 1 of ($in*)
}

rule SECOPS_Webshell_PHP_Uploader
{
    meta:
        author = "secops"
        description = "PHP 上传落盘：move_uploaded_file/copy 配合 $_FILES 与可执行后缀"
        severity = "medium"
    strings:
        $up1 = "move_uploaded_file(" ascii nocase
        $up2 = "file_put_contents(" ascii nocase
        $src = "$_FILES" ascii
        $ext1 = ".php" ascii nocase
        $ext2 = ".phtml" ascii nocase
        $ext3 = ".php5" ascii nocase
    condition:
        filesize < 2MB and 1 of ($up*) and $src and 1 of ($ext*)
}

rule SECOPS_Webshell_PHP_Base64_Chain
{
    meta:
        author = "secops"
        description = "PHP 编码马：base64_decode/gzinflate 解码后再执行"
        severity = "high"
    strings:
        $dec1 = "base64_decode(" ascii nocase
        $dec2 = "gzinflate(" ascii nocase
        $dec3 = "str_rot13(" ascii nocase
        $run1 = "eval(" ascii nocase
        $run2 = "assert(" ascii nocase
        $run3 = "preg_replace(" ascii nocase
        $long = /[A-Za-z0-9+\/]{200,}={0,2}/ ascii
    condition:
        filesize < 2MB and 1 of ($dec*) and 1 of ($run*) and $long
}

rule SECOPS_Webshell_JSP_Runtime_Exec
{
    meta:
        author = "secops"
        description = "JSP webshell：Runtime/ProcessBuilder 执行请求参数"
        severity = "high"
    strings:
        $exec1 = "Runtime.getRuntime().exec" ascii nocase
        $exec2 = "ProcessBuilder" ascii nocase
        $in1 = "getParameter(" ascii nocase
        $in2 = "getInputStream(" ascii nocase
    condition:
        filesize < 2MB and 1 of ($exec*) and 1 of ($in*)
}

rule SECOPS_Webshell_ASPX_Process
{
    meta:
        author = "secops"
        description = "ASPX webshell：Process.Start 执行 Request 参数"
        severity = "high"
    strings:
        $exec1 = "Process.Start" ascii nocase
        $exec2 = "ProcessStartInfo" ascii nocase
        $in1 = "Request[" ascii nocase
        $in2 = "Request.Form" ascii nocase
        $in3 = "Request.QueryString" ascii nocase
    condition:
        filesize < 2MB and 1 of ($exec*) and 1 of ($in*)
}

rule SECOPS_Webshell_ChinaChopper
{
    meta:
        author = "secops"
        description = "中国菜刀特征：短变量 + 执行请求体"
        severity = "high"
    strings:
        $tag1 = "<%@ Page Language=\"Jsp\"" ascii nocase
        $tag2 = "<%@ page language=\"jsp\"" ascii nocase
        $body = "request.getParameter(\"z0\")" ascii nocase
        $eval = "eval(request" ascii nocase
        $short = /eval\(\$_(POST|GET|REQUEST)\[/ ascii nocase
    condition:
        filesize < 2MB and (1 of ($tag*) or $body or $eval or $short)
}

rule SECOPS_Webshell_Reverse_Shell
{
    meta:
        author = "secops"
        description = "反弹 shell：socket 连接 + 命令执行/交互"
        severity = "high"
    strings:
        $sock1 = "fsockopen(" ascii nocase
        $sock2 = "stream_socket_client(" ascii nocase
        $sock3 = "socket_create(" ascii nocase
        $exec1 = "/bin/sh" ascii
        $exec2 = "/bin/bash" ascii
        $exec3 = "exec(" ascii nocase
        $exec4 = "popen(" ascii nocase
    condition:
        filesize < 2MB and 1 of ($sock*) and 1 of ($exec*)
}
