<?php
declare(strict_types=1);

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443);

session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: strict-origin-when-cross-origin');

// كلمة السر الخاصة بالدخول (بدّلها باللي بغيتي)
$ACCESS_CODE = '0500';
$MAX_ATTEMPTS = 5;
$LOCK_SECONDS = 120;

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (!isset($_SESSION['auth_guard']) || !is_array($_SESSION['auth_guard'])) {
    $_SESSION['auth_guard'] = ['fails' => 0, 'lock_until' => 0];
}

$errorMsg = '';
$now = time();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = (string)($_POST['csrf_token'] ?? '');
    if (!hash_equals($_SESSION['csrf_token'], $token)) {
        http_response_code(403);
        die('طلب غير صالح.');
    }

    $action = (string)($_POST['action'] ?? '');

    if ($action === 'login') {
        $lockUntil = (int)$_SESSION['auth_guard']['lock_until'];
        if ($lockUntil > $now) {
            $wait = $lockUntil - $now;
            $errorMsg = "محاولات كثيرة. عاود جرّب من بعد {$wait} ثانية.";
        } else {
            if ($lockUntil !== 0 && $lockUntil <= $now) {
                $_SESSION['auth_guard'] = ['fails' => 0, 'lock_until' => 0];
            }

            $code = trim((string)($_POST['code'] ?? ''));
            if (hash_equals($ACCESS_CODE, $code)) {
                $_SESSION['auth_guard'] = ['fails' => 0, 'lock_until' => 0];
                session_regenerate_id(true);
                $_SESSION['logged_in'] = true;
                $_SESSION['login_time'] = date('H:i:s', $now);
                header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
                exit;
            } else {
                $_SESSION['auth_guard']['fails'] = (int)$_SESSION['auth_guard']['fails'] + 1;
                if ($_SESSION['auth_guard']['fails'] >= $MAX_ATTEMPTS) {
                    $_SESSION['auth_guard']['lock_until'] = $now + $LOCK_SECONDS;
                    $errorMsg = "تم الإيقاف المؤقت لمدة {$LOCK_SECONDS} ثانية.";
                } else {
                    $left = $MAX_ATTEMPTS - (int)$_SESSION['auth_guard']['fails'];
                    $errorMsg = "الرمز غلط. باقي لك {$left} محاولات.";
                }
            }
        }
    } elseif ($action === 'logout') {
        $_SESSION['logged_in'] = false;
        unset($_SESSION['login_time']);
        session_regenerate_id(true);
        header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
        exit;
    }
}

$loggedIn = !empty($_SESSION['logged_in']);
$csrf = $_SESSION['csrf_token'];
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>مساحتي الخاصة • PHP</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Cairo', sans-serif; }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4">
    <div class="w-full max-w-md">
        <?php if (!$loggedIn): ?>
            <div class="bg-slate-900 border border-slate-800 rounded-3xl p-6 sm:p-8 shadow-2xl space-y-5">
                <div class="text-center space-y-1">
                    <span class="inline-block px-3 py-1 rounded-full text-xs font-extrabold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                        دخول آمن • PHP
                    </span>
                    <h1 class="text-2xl font-extrabold text-white pt-1">أهلاً بك</h1>
                    <p class="text-xs text-slate-400">دخل الرمز السري باش تفتح المساحة ديالك</p>
                </div>

                <?php if ($errorMsg !== ''): ?>
                    <div class="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-bold text-center">
                        <?= htmlspecialchars($errorMsg, ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

                <form method="POST" class="space-y-4">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="action" value="login">

                    <div>
                        <label for="code" class="block text-xs font-bold text-slate-300 mb-1.5">الرمز السري</label>
                        <input type="password" id="code" name="code" required autofocus
                            placeholder="••••"
                            class="w-full px-4 py-3 rounded-xl bg-slate-950 border border-slate-700 text-center text-base font-extrabold tracking-widest focus:outline-none focus:border-indigo-400">
                    </div>

                    <button type="submit"
                        class="w-full py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-extrabold transition">
                        دخول
                    </button>
                </form>
            </div>
        <?php else: ?>
            <div class="bg-slate-900 border border-slate-800 rounded-3xl p-6 sm:p-8 shadow-2xl space-y-6">
                <div class="flex items-center justify-between border-b border-slate-800 pb-4">
                    <div>
                        <h1 class="text-xl font-extrabold text-white">مرحباً محمد أمين</h1>
                        <p class="text-xs text-slate-400">وقت الدخول: <?= htmlspecialchars((string)($_SESSION['login_time'] ?? '--:--'), ENT_QUOTES, 'UTF-8') ?></p>
                    </div>
                    <form method="POST">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="action" value="logout">
                        <button type="submit"
                            class="px-3.5 py-2 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 text-xs font-extrabold transition">
                            خروج
                        </button>
                    </form>
                </div>

                <div class="grid grid-cols-2 gap-3 text-center">
                    <div class="p-4 rounded-2xl bg-slate-950 border border-slate-800">
                        <p class="text-xs text-slate-400">حالة الجلسة</p>
                        <p class="text-sm font-extrabold text-emerald-400 mt-1">نشطة ومحمية</p>
                    </div>
                    <div class="p-4 rounded-2xl bg-slate-950 border border-slate-800">
                        <p class="text-xs text-slate-400">نسخة PHP</p>
                        <p dir="ltr" class="text-sm font-extrabold text-sky-400 mt-1"><?= htmlspecialchars(PHP_VERSION, ENT_QUOTES, 'UTF-8') ?></p>
                    </div>
                </div>

                <div class="p-4 rounded-2xl bg-indigo-500/10 border border-indigo-500/20 text-xs text-indigo-200 leading-relaxed">
                    هاد الصفحة تقدر تزيد فيها اللي بغيتي: ملاحظات، تمارين، روابط، أو أزرار لأدواتك في المشروع.
                </div>
            </div>
        <?php endif; ?>
    </div>
</body>
</html>
