// Render the stored palette before the first stylesheet, even on guest and error pages.
(() => {
    'use strict';
    const root = document.documentElement;
    const key = 'voiceProbeTheme';
    let initial = 'light';
    try { initial = localStorage.getItem(key); } catch { /* Private browsing can disable storage. */ }
    root.dataset.bsTheme = initial === 'dark' ? 'dark' : 'light';

    function display(theme) {
        const dark = theme === 'dark';
        root.dataset.bsTheme = dark ? 'dark' : 'light';
        for (const button of document.querySelectorAll('[data-theme-switch]')) {
            button.hidden = false;
            button.setAttribute('aria-pressed', String(dark));
            button.title = dark ? 'Passer en mode clair' : 'Passer en mode nuit';
        }
        document.dispatchEvent(new Event('voiceprobe:theme'));
    }

    document.addEventListener('DOMContentLoaded', () => {
        display(root.dataset.bsTheme);
        for (const button of document.querySelectorAll('[data-theme-switch]')) {
            button.addEventListener('click', () => {
                display(root.dataset.bsTheme === 'dark' ? 'light' : 'dark');
                try { localStorage.setItem(key, root.dataset.bsTheme); } catch { /* The current page still works. */ }
            });
        }
    });
    window.addEventListener('storage', event => {
        if (event.key === key || event.key === null) display(event.newValue);
    });
})();
