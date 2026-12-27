// Lint for the browser modules in static/js. It catches a missing import or a
// misspelt name, which a module otherwise only reports when that code runs:
//   docker run --rm -v "$PWD":/w -w /w node:alpine npx -y eslint@9 static/js
const browser = ['CSS', 'Event', 'EventSource', 'FormData', 'MouseEvent', 'URL', 'URLSearchParams', 'clearInterval', 'clearTimeout',
  'console', 'document', 'Event', 'EventTarget', 'fetch', 'history', 'localStorage', 'location', 'navigator', 'performance', 'requestAnimationFrame', 'setInterval', 'setTimeout', 'window',
 'DOMPoint', 'IntersectionObserver', 'Node', 'NodeFilter', 'ResizeObserver', 'addEventListener', 'btoa', 'cancelAnimationFrame', 'innerHeight', 'innerWidth',
 'isSecureContext', 'scrollBy', 'scrollTo', 'scrollY'];

export default [{
  files: ['static/js/**/*.js'],
  languageOptions: { ecmaVersion: 2024, sourceType: 'module', globals: Object.fromEntries(browser.map((g) => [g, 'readonly'])) },
  rules: {
    'no-undef': 'error',
    'no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none' }],
    'no-redeclare': 'error',
    'no-import-assign': 'error',
    'no-dupe-keys': 'error',
    'no-unreachable': 'error',
  },
}];
