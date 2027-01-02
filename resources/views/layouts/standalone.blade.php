@php
    $assetVersion = \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion();
@endphp
<!doctype html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <meta name="theme-color" content="#11151d">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="WebSSH">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <title>WebSSH Workspace — LibreNMS</title>
    <link rel="manifest" href="{{ route('webssh.workspace.manifest') }}" crossorigin="use-credentials">
    <link rel="icon" type="image/svg+xml" href="{{ route('webssh.asset', ['file' => 'webssh-icon.svg', 'v' => $assetVersion]) }}">
    <link rel="icon" type="image/png" sizes="192x192" href="{{ route('webssh.asset', ['file' => 'webssh-icon-192.png', 'v' => $assetVersion]) }}">
    <link rel="apple-touch-icon" sizes="192x192" href="{{ route('webssh.asset', ['file' => 'webssh-icon-192.png', 'v' => $assetVersion]) }}">
    <link href="{{ asset('css/fontawesome.min.css') }}" rel="stylesheet">
    <link href="{{ asset('css/v4-shims.min.css') }}" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; }
        html, body {
            margin: 0;
            padding: 0;
            min-height: 100vh;
            background: #11151d;
            color: #dce4f0;
            color-scheme: dark;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            font-size: 13px;
        }
        body.dark .container-fluid.wssh-wrap {
            width: 100%;
            margin: 0;
            display: flex;
            flex-direction: column;
            min-height: 100vh;
        }
        @media (min-width: 721px) {
            body.dark .container-fluid.wssh-wrap {
                height: 100vh;
            }
            body.dark .container-fluid.wssh-wrap > .wssh-ws-wrap:not(.is-fullscreen) {
                flex: 1 1 auto;
                height: auto;
                min-height: 0;
            }
        }
        body.dark .wssh-nav { background: #141821; border-color: #2b3240; }
        body.dark .wssh-nav .wssh-nav-item { color: #cbd5e1; }
        body.dark .wssh-nav .wssh-nav-item:hover { background: #232b3a; color: #fff; }
        body.dark .wssh-nav .wssh-nav-item[aria-current="page"] { background: #1f4b82; color: #fff; border-color: #58a6ff; }
        .label {
            display: inline-block;
            padding: 2px 6px;
            font-size: 11px;
            font-weight: 600;
            line-height: 1.2;
            border-radius: 4px;
            color: #fff;
            vertical-align: middle;
        }
        .label-info { background: #2563eb; }
        .label-success { background: #16a34a; }
        .label-warning { background: #d97706; }
        .btn {
            display: inline-block;
            padding: 4px 10px;
            font-size: 12px;
            line-height: 1.4;
            border-radius: 5px;
            border: 1px solid #364154;
            background: #232b3a;
            color: #dce4f0;
            cursor: pointer;
            text-decoration: none;
        }
        .btn:hover { background: #2d374a; color: #fff; }
        .btn-xs { padding: 2px 7px; font-size: 11px; }
        .btn-primary { background: #1f4b82; border-color: #58a6ff; color: #fff; }
        .btn-danger { background: #3b1f24; border-color: #7a333c; color: #f8b4bc; }
    </style>
</head>
<body class="dark">
@yield('content')
</body>
</html>
