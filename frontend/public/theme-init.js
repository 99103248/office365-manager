try {
  const theme = localStorage.getItem('office365.theme')
  if (theme === 'light' || theme === 'dark') {
    document.documentElement.dataset.theme = theme
  }
} catch {
  // Ignore storage restrictions in private mode
}
