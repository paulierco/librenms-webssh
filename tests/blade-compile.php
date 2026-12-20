<?php

declare(strict_types=1);

$viewsDir = realpath(__DIR__.'/../resources/views');
if ($viewsDir === false || ! is_dir($viewsDir)) {
    fwrite(STDERR, "FAIL views directory not found\n");
    exit(1);
}

$files = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($viewsDir));
foreach ($it as $file) {
    if ($file->isFile() && str_ends_with($file->getFilename(), '.blade.php')) {
        $files[] = $file->getPathname();
    }
}
sort($files);

$failed = 0;
foreach ($files as $path) {
    $rel = ltrim(str_replace(dirname(__DIR__), '', $path), '/');
    $src = (string) file_get_contents($path);
    if (preg_match('/@php\s*\([^()\n]*\(/', $src)) {
        fwrite(STDERR, "FAIL nested parentheses in inline @php(...) in {$rel}\n");
        $failed++;
    } else {
        echo "PASS no nested parens in inline @php(...) in {$rel}\n";
    }
}

$librenmsRoot = is_file('/opt/librenms/bootstrap/app.php') ? '/opt/librenms' : null;
if ($librenmsRoot !== null) {
    require $librenmsRoot.'/vendor/autoload.php';
    $app = require $librenmsRoot.'/bootstrap/app.php';
    $app->make(\Illuminate\Contracts\Console\Kernel::class)->bootstrap();
    $compiler = $app['blade.compiler'];
    foreach ($files as $path) {
        $rel = ltrim(str_replace(dirname(__DIR__), '', $path), '/');
        $compiled = $compiler->compileString((string) file_get_contents($path));
        $tmp = tempnam(sys_get_temp_dir(), 'wssh_blade_');
        file_put_contents($tmp, $compiled);
        $out = [];
        $code = 1;
        exec('php -l '.escapeshellarg($tmp).' 2>&1', $out, $code);
        @unlink($tmp);
        if ($code !== 0) {
            fwrite(STDERR, "FAIL Blade compile {$rel}: ".implode(' ', $out)."\n");
            $failed++;
        } else {
            echo "PASS Blade compiles cleanly: {$rel}\n";
        }
        // Reject accidental Blade {{ }} echo interpolation compiled inside <script> blocks (catches bug F1).
        if (preg_match_all('/<script\b[^>]*>([\s\S]*?)<\/script>/i', $compiled, $scriptMatches)) {
            $scriptLeak = false;
            foreach ($scriptMatches[1] as $jsBlock) {
                if (str_contains($jsBlock, '<?php echo e(')) {
                    $scriptLeak = true;
                    break;
                }
            }
            if ($scriptLeak) {
                fwrite(STDERR, "FAIL Blade echoed {{ }} inside <script> in {$rel} (use @{{ }})\n");
                $failed++;
            } else {
                echo "PASS no Blade echo inside <script> in {$rel}\n";
            }
        }
    }
}

if ($failed > 0) {
    exit(1);
}
echo "All Blade checks passed.\n";
