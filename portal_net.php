<?php
declare(strict_types=1);
session_start();

// كلمات السر المعتمدة للأستاذ / الإدارة
$ALLOWED_CODES = ['0500', '@0102'];

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(24));
}

$loginError = '';
$probeResult = null;
$probeError = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = (string)($_POST['csrf_token'] ?? '');
    if (!hash_equals($_SESSION['csrf_token'], $token)) {
        http_response_code(403);
        die('طلب غير صالح (CSRF).');
    }

    $action = (string)($_POST['action'] ?? '');

    if ($action === 'login') {
        $enteredCode = trim((string)($_POST['admin_code'] ?? ''));
        $matched = false;
        foreach ($ALLOWED_CODES as $validCode) {
            if (hash_equals($validCode, $enteredCode)) {
                $matched = true;
                break;
            }
        }
        if ($matched) {
            session_regenerate_id(true);
            $_SESSION['admin_auth'] = true;
            header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
            exit;
        } else {
            $loginError = 'كلمة السر غير صحيحة. جرب الرمز الصحيح.';
        }
    } elseif ($action === 'logout') {
        $_SESSION['admin_auth'] = false;
        session_regenerate_id(true);
        header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
        exit;
    } elseif ($action === 'probe' && !empty($_SESSION['admin_auth'])) {
        $rawUrl = trim((string)($_POST['target_url'] ?? ''));
        $parts = parse_url($rawUrl);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = (string)($parts['host'] ?? '');

        if (!filter_var($rawUrl, FILTER_VALIDATE_URL) || !in_array($scheme, ['http', 'https'], true) || $host === '') {
            $probeError = 'المرجو إدخال رابط صحيح يبدأ بـ https:// أو http://';
        } elseif (in_array(strtolower($host), ['localhost', '127.0.0.1', '::1'], true)) {
            $probeError = 'غير مسموح بفحص العناوين المحلية (Localhost).';
        } else {
            $ipList = gethostbynamel($host) ?: [];
            $hasPrivateIp = false;
            foreach ($ipList as $ip) {
                if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    $hasPrivateIp = true;
                    break;
                }
            }

            if ($hasPrivateIp) {
                $probeError = 'غير مسموح بفحص عناوين الشبكة الداخلية الخاصة.';
            } elseif (!function_exists('curl_init')) {
                $probeError = 'إضافة cURL غير مفعلة في السيرفر.';
            } else {
                $ch = curl_init($rawUrl);
                curl_setopt_array($ch, [
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_FOLLOWLOCATION => true,
                    CURLOPT_MAXREDIRS => 3,
                    CURLOPT_TIMEOUT => 6,
                    CURLOPT_CONNECTTIMEOUT => 4,
                    CURLOPT_NOBODY => true,
                    CURLOPT_USERAGENT => 'MassarServerProbe/1.0'
                ]);
                $ok = curl_exec($ch);
                $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
                $totalTimeMs = (int)round(((float)curl_getinfo($ch, CURLINFO_TOTAL_TIME)) * 1000);
                $primaryIp = (string)curl_getinfo($ch, CURLINFO_PRIMARY_IP);
                $curlErr = curl_error($ch);
                curl_close($ch);

                if ($ok === false && $httpCode === 0) {
                    $probeError = 'تعذر الوصول للهدف: ' . ($curlErr ?: 'انتهت المهلة');
                } else {
                    $probeResult = [
                        'url' => $rawUrl,
                        'httpCode' => $httpCode,
                        'latencyMs' => $totalTimeMs,
                        'remoteIp' => $primaryIp ?: 'غير متوفر'
                    ];
                }
            }
        }
    }
}

$isAuthed = !empty($_SESSION['admin_auth']);
$csrf = $_SESSION['csrf_token'];
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>بوابة الإدارة وفحص الشبكة • PHP</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Cairo', sans-serif; }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen p-4 sm:p-8">
    <div class="max-w-2xl mx-auto">
        <?php if (!$isAuthed): ?>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-xl space-y-5 mt-8">
                <div>
                    <span class="inline-block px-3 py-1 rounded-full text-xs font-extrabold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 mb-2">
                        فضاء الإدارة / الأستاذ • PHP
                    </span>
                    <h1 class="text-xl sm:text-2xl font-extrabold text-white">تسجيل الدخول</h1>
                    <p class="text-xs text-slate-400 mt-1">أدخل كلمة السر للولوج إلى لوحة الفحص والتحكم</p>
                </div>

                <?php if ($loginError !== ''): ?>
                    <div class="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-bold">
                        <?= htmlspecialchars($loginError, ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

                <form method="POST" class="space-y-4">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="action" value="login">
                    <div>
                        <label for="admin_code" class="block text-xs font-bold text-slate-300 mb-1.5">كلمة السر</label>
                        <input type="password" id="admin_code" name="admin_code" required autofocus
                            placeholder="أدخل كلمة السر"
                            class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm font-extrabold focus:outline-none focus:border-emerald-400">
                    </div>
                    <button type="submit" class="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-extrabold transition">
                        دخول
                    </button>
                </form>
            </div>
        <?php else: ?>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-xl space-y-6">
                <div class="flex items-center justify-between gap-3 border-b border-slate-800 pb-4">
                    <div>
                        <h1 class="text-lg sm:text-xl font-extrabold text-white">لوحة فحص الاتصال من السيرفر (PHP cURL)</h1>
                        <p class="text-xs text-slate-400">جلسة مفعّلة ومحميّة بـ Session و CSRF Token</p>
                    </div>
                    <form method="POST">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="action" value="logout">
                        <button type="submit" class="px-3.5 py-2 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 text-xs font-extrabold transition">
                            خروج
                        </button>
                    </form>
                </div>

                <?php if ($probeError !== ''): ?>
                    <div class="p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-bold">
                        <?= htmlspecialchars($probeError, ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

                <form method="POST" class="space-y-4">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="action" value="probe">
                    <div>
                        <label for="target_url" class="block text-xs font-bold text-slate-300 mb-1.5">الرابط المراد فحصه من جهة السيرفر</label>
                        <input type="url" id="target_url" name="target_url" dir="ltr" required
                            value="<?= htmlspecialchars((string)($_POST['target_url'] ?? 'https://1.1.1.1'), ENT_QUOTES, 'UTF-8') ?>"
                            placeholder="https://example.com"
                            class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-emerald-400">
                    </div>
                    <button type="submit" class="px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-extrabold transition">
                        فحص الاتصال الآن
                    </button>
                </form>

                <?php if ($probeResult !== null): ?>
                    <div class="p-4 rounded-xl bg-slate-950 border border-emerald-500/30 space-y-2 text-xs">
                        <p class="font-extrabold text-emerald-400">نتيجة الفحص بنجاح</p>
                        <p class="text-slate-300">الرابط: <span dir="ltr" class="font-mono"><?= htmlspecialchars($probeResult['url'], ENT_QUOTES, 'UTF-8') ?></span></p>
                        <p class="text-slate-300">كود الحالة: <span class="font-extrabold text-white"><?= (int)$probeResult['httpCode'] ?></span></p>
                        <p class="text-slate-300">زمن الاستجابة: <span class="font-extrabold text-sky-300"><?= (int)$probeResult['latencyMs'] ?> ms</span></p>
                        <p class="text-slate-300">عنوان IP المستهدف: <span dir="ltr" class="font-mono text-amber-300"><?= htmlspecialchars($probeResult['remoteIp'], ENT_QUOTES, 'UTF-8') ?></span></p>
                    </div>
                <?php endif; ?>
            </div>
        <?php endif; ?>
    </div>
</body>
</html>
