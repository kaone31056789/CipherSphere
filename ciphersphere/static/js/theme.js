/* Runs before first paint, so the chosen theme never flashes. */
document.documentElement.classList.add('js');
try { const t = localStorage.getItem('ciphersphere-theme'); if (t === 'dark' || t === 'light') document.documentElement.dataset.theme = t; } catch { /* private mode */ }
