import { buttonScript, buttonScriptHash, callbackIcons, fontCss } from './generated/callback-assets.mjs';

const CONTENT = {
  complete: {
    title: (name) => `${name} подключён`,
    description: 'Вернитесь в Telegram — привязка завершится автоматически.',
    hint: 'Эту вкладку можно закрыть.',
    icon: 'check_circle',
  },
  denied: {
    title: () => 'Подключение отменено',
    description: 'Вы не предоставили доступ к аккаунту. Ничего не подключено.',
    hint: 'Если передумаете, начните привязку заново в Telegram.',
    icon: 'cancel',
  },
  expired: {
    title: () => 'Ссылка устарела',
    description: 'Эта ссылка недействительна или срок её действия истёк.',
    hint: 'Вернитесь в Telegram и начните привязку заново.',
    icon: 'schedule',
  },
  unavailable: {
    title: () => 'Сервис недоступен',
    description: 'Сейчас не получается завершить подключение. Попробуйте чуть позже.',
    hint: 'Новый запрос на привязку можно открыть в Telegram.',
    icon: 'warning_amber',
  },
  handled: {
    title: () => 'Запрос уже обработан',
    description: 'Повторно открывать эту ссылку не нужно. Проверьте результат в Telegram.',
    hint: 'Эту вкладку можно закрыть.',
    icon: 'info',
  },
  error: {
    title: () => 'Не удалось подключить аккаунт',
    description: 'Сервис не подтвердил авторизацию. Аккаунт не подключён.',
    hint: 'Вернитесь в Telegram и попробуйте ещё раз.',
    icon: 'error_outline',
  },
};

export function callbackPage(state, provider, status = 200) {
  // No provider error text, identity, code or state nonce is reflected in HTML.
  const kind = Object.hasOwn(CONTENT, state) ? state : 'error';
  const content = CONTENT[kind];
  const name = provider === 'github' ? 'GitHub' : provider === 'wakatime' ? 'WakaTime' : 'Аккаунт';
  const title = content.title(name);
  const html = `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#101113">
  <title>${title} · nonFeature</title>
  <style>
    ${fontCss}
    :root {
      color-scheme: dark;
      font-family: "Google Sans", sans-serif;
      --md-ref-typeface-brand: "Google Sans";
      --md-ref-typeface-plain: "Google Sans";
      /* Brand values from nonFeature/site src/index.css. */
      --md-sys-color-primary: #eec643;
      --md-sys-color-on-primary: #101113;
      --md-sys-color-secondary: #e24700;
      --md-sys-color-surface: #101113;
      --md-sys-color-surface-container: #1b1e24;
      --md-sys-color-surface-container-high: #2d2d2a;
      --md-sys-color-on-surface: #f3f4f6;
      --md-sys-color-on-surface-variant: #b9bbc2;
      --md-sys-color-outline-variant: #383834;
      --md-sys-color-error: #ffb59b;
      --md-filled-button-container-height: 48px;
      --md-filled-button-label-text-size: .9375rem;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100dvh;
      padding: 24px;
      display: grid;
      align-content: center;
      justify-items: center;
      color: var(--md-sys-color-on-surface);
      background: var(--md-sys-color-surface);
    }
    main { width: min(100%, 496px); min-width: 0; }
    .brand { display: flex; align-items: center; gap: 12px; margin: 0 0 24px 4px; }
    .brand svg { width: 40px; height: 40px; border-radius: 12px; flex: none; }
    .brand-name { font-family: "Feature Mono", monospace; font-size: 1.125rem; font-weight: 500; letter-spacing: -.02em; }
    .panel {
      padding: 32px;
      background: var(--md-sys-color-surface-container-high);
      border: 1px solid #eec6431f;
      border-radius: 28px;
    }
    .context { display: flex; align-items: center; gap: 10px; margin-bottom: 24px; color: var(--md-sys-color-on-surface-variant); font-size: .875rem; line-height: 1.5; }
    .context svg { width: 24px; height: 24px; flex: none; color: var(--md-sys-color-primary); }
    [data-state="error"] .context svg, [data-state="unavailable"] .context svg { color: var(--md-sys-color-error); }
    h1 { margin: 0; font-size: clamp(1.75rem, 1.4rem + 1.3vw, 2rem); font-weight: 500; line-height: 1.25; letter-spacing: -.025em; text-wrap: balance; overflow-wrap: anywhere; }
    p { margin: 16px 0 0; font-size: 1rem; line-height: 1.5; color: var(--md-sys-color-on-surface-variant); text-wrap: pretty; }
    .actions { margin-top: 28px; }
    md-filled-button { max-width: 100%; }
    /* A real native link remains usable if JS is disabled or fails. */
    a#telegram-link { display: inline-flex; align-items: center; gap: 8px; min-height: 48px; padding: 12px 24px; border-radius: 9999px; color: var(--md-sys-color-on-primary); background: var(--md-sys-color-primary); font-size: .9375rem; font-weight: 500; text-decoration: none; }
    a#telegram-link:focus-visible { outline: 3px solid var(--md-sys-color-primary); outline-offset: 4px; }
    #telegram-link svg { width: 18px; height: 18px; flex: none; }
    .hint { padding-top: 20px; margin-top: 24px; border-top: 1px solid var(--md-sys-color-outline-variant); font-size: .875rem; line-height: 1.5; }
    @media (max-width: 480px) {
      body { padding: 20px 16px; }
      .brand { margin-bottom: 20px; }
      .panel { padding: 28px 24px; }
    }
    @media (max-height: 520px) and (min-width: 481px) {
      body { padding-block: 16px; }
      .brand { margin-bottom: 16px; }
      .panel { padding-block: 24px; }
      .context { margin-bottom: 16px; }
      .actions { margin-top: 20px; }
      .hint { margin-top: 20px; padding-top: 16px; }
    }
    @media (prefers-reduced-motion: reduce) {
      md-filled-button { --md-ripple-hover-duration: 0ms; --md-ripple-pressed-duration: 0ms; }
    }
    @media (forced-colors: active) { .panel { border-color: CanvasText; } }
  </style>
</head>
<body>
  <main data-state="${kind}" aria-labelledby="callback-title">
    <header class="brand">
      <svg viewBox="0 0 1000 1000" aria-hidden="true">
        <rect width="1000" height="1000" fill="#eec643"/>
        <path d="M244.634 680H182.234V377H239.834L240.434 412.4H243.434L289.034 377H409.634L458.234 458.6V680H395.834V476.6L374.234 440H305.234L244.634 482V680ZM846.8 284V342.8H596V451.4H810.8V514.4H596V680H536V284H846.8Z" fill="#101113"/>
      </svg>
      <span class="brand-name">nonFeature</span>
    </header>
    <div class="panel">
      <div class="context">
        ${callbackIcons[content.icon]}
        <span>Heatmap / ${name}</span>
      </div>
      <h1 id="callback-title">${title}</h1>
      <p>${content.description}</p>
      <div class="actions">
        <a id="telegram-link" href="tg://">
          ${callbackIcons.send}
          Вернуться в Telegram
        </a>
      </div>
      <p class="hint">${content.hint}</p>
    </div>
  </main>
  <script>${buttonScript}</script>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': `default-src 'none'; script-src 'sha256-${buttonScriptHash}'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    },
  });
}