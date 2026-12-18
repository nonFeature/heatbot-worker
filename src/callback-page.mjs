import { callbackIcons, fontCss } from './generated/callback-assets.mjs';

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
  <meta name="theme-color" content="#18191b">
  <title>${title} · nonFeature</title>
  <style>
    ${fontCss}
    :root {
      color-scheme: dark;
      font-family: "Manrope", system-ui, sans-serif;
      font-synthesis: none;
      text-rendering: optimizeLegibility;
      --site-bg: #18191b;
      --site-surface: #222325;
      --site-raised: #2c2d2f;
      --site-text: #f4f4f3;
      --site-muted: #a4a5a6;
      --site-accent: #eec643;
      --site-border: #6d6f73;
    }
    * { box-sizing: border-box; }
    body {
      min-block-size: 100vh;
      min-block-size: 100svh;
      margin: 0;
      color: var(--site-text);
      background: var(--site-bg);
    }
    .site-header {
      inline-size: min(100%, 81rem);
      min-block-size: 5rem;
      margin-inline: auto;
      padding-inline: clamp(1.5rem, 5vw, 4.5rem);
      display: flex;
      align-items: center;
    }
    .brand { display: inline-flex; align-items: center; gap: .75rem; color: inherit; text-decoration: none; }
    .brand svg { inline-size: 2.5rem; block-size: 2.5rem; flex: none; border-radius: .5rem; }
    .brand-name { font-family: "Feature Mono", monospace; font-size: 1.125rem; font-weight: 500; line-height: 1.2; letter-spacing: -.02em; }
    main {
      inline-size: min(100%, 81rem);
      min-block-size: calc(100svh - 5rem);
      margin-inline: auto;
      padding: clamp(5rem, 12vh, 9rem) clamp(1.5rem, 5vw, 4.5rem);
      display: grid;
      align-content: center;
    }
    .result { inline-size: min(100%, 54rem); }
    .context { display: flex; align-items: center; gap: .75rem; margin: 0 0 1.5rem; color: var(--site-muted); font-size: .875rem; line-height: 1.5; }
    .context svg { inline-size: 1.5rem; block-size: 1.5rem; flex: none; color: var(--site-accent); }
    h1 { max-inline-size: 15ch; margin: 0; font-size: clamp(2.75rem, 3vw + 1rem, 4.5rem); font-weight: 600; line-height: 1.1; letter-spacing: -.04em; text-wrap: balance; overflow-wrap: anywhere; }
    .description { max-inline-size: 42rem; margin: 1.25rem 0 0; color: var(--site-muted); font-size: 1.125rem; line-height: 1.55; text-wrap: pretty; }
    .actions { margin-block-start: 2rem; }
    a#telegram-link {
      inline-size: fit-content;
      min-block-size: 3rem;
      max-inline-size: 100%;
      padding: .75rem 1.25rem;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: .625rem;
      border: 0;
      border-radius: .75rem;
      color: #18191b;
      background: var(--site-accent);
      font: 600 .9375rem/1.25 "Manrope", system-ui, sans-serif;
      text-align: center;
      text-decoration: none;
      transition: background-color 140ms ease, color 140ms ease;
    }
    a#telegram-link:hover { background: #f4d46b; }
    a#telegram-link:focus-visible { outline: 2px solid var(--site-accent); outline-offset: 4px; }
    #telegram-link svg { inline-size: 1.125rem; block-size: 1.125rem; flex: none; }
    .hint { max-inline-size: 42rem; margin: 1.5rem 0 0; color: var(--site-muted); font-size: .875rem; line-height: 1.5; text-wrap: pretty; }
    @media (max-width: 30em) {
      .site-header { min-block-size: 4.5rem; }
      .brand svg { inline-size: 2rem; block-size: 2rem; }
      .brand-name { font-size: 1.0625rem; }
      main { min-block-size: calc(100svh - 4.5rem); padding-block: 3.5rem; }
      h1 { font-size: clamp(2.5rem, 11vw, 3.25rem); }
      .description { font-size: 1rem; }
      a#telegram-link { inline-size: 100%; }
    }
    @media (max-height: 32.5rem) and (min-width: 30.001em) {
      main { padding-block: 2rem; }
      .context { margin-block-end: 1rem; }
      .actions { margin-block-start: 1.25rem; }
      .hint { margin-block-start: 1rem; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after { scroll-behavior: auto !important; transition-duration: 0.01ms !important; }
    }
    @media (forced-colors: active) {
      a#telegram-link { border: 1px solid ButtonText; color: ButtonText; background: ButtonFace; }
      .context svg { color: currentColor; }
    }
  </style>
</head>
<body>
  <header class="site-header">
    <div class="brand">
      <svg viewBox="0 0 1000 1000" aria-hidden="true">
        <rect width="1000" height="1000" fill="#eec643"/>
        <path d="M244.634 680H182.234V377H239.834L240.434 412.4H243.434L289.034 377H409.634L458.234 458.6V680H395.834V476.6L374.234 440H305.234L244.634 482V680ZM846.8 284V342.8H596V451.4H810.8V514.4H596V680H536V284H846.8Z" fill="#18191b"/>
      </svg>
      <span class="brand-name">nonFeature</span>
    </div>
  </header>
  <main data-state="${kind}" aria-labelledby="callback-title">
    <section class="result">
      <p class="context">
        ${callbackIcons[content.icon]}
        <span>Heatmap / ${name}</span>
      </p>
      <h1 id="callback-title">${title}</h1>
      <p class="description">${content.description}</p>
      <div class="actions">
        <a id="telegram-link" href="tg://">
          ${callbackIcons.send}
          Вернуться в Telegram
        </a>
      </div>
      <p class="hint">${content.hint}</p>
    </section>
  </main>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  });
}