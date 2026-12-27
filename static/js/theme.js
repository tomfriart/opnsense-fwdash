// Before the page is drawn: the colours this browser chose last (dark at first).
document.documentElement.dataset.theme = localStorage.getItem('fwdash.theme') === '"light"' ? 'light' : 'dark';
