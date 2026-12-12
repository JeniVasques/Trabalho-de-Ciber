(function () {
  var el = document.getElementById('dados-graficos');
  if (!el || typeof Chart === 'undefined') return;
  var d = JSON.parse(el.textContent);

  var corSev = { 'Crítica': '#b42318', 'Alta': '#d9480f', 'Média': '#d4a106', 'Baixa': '#2f6fd1', 'Informativa': '#9aa0aa' };
  var corStatus = { 'Aberto': '#b42318', 'Em correção': '#d4a106', 'Corrigido': '#2b8a3e', 'Risco aceito': '#9aa0aa' };

  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.color = '#4b5563';
  var semLegenda = { legend: { display: false } };
  var eixoInteiro = { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#eef0f3' } };

  new Chart(document.getElementById('chSev'), {
    type: 'bar',
    data: { labels: d.sev.labels, datasets: [{ data: d.sev.values, backgroundColor: d.sev.labels.map(function (l) { return corSev[l]; }), borderRadius: 4 }] },
    options: { maintainAspectRatio: false, plugins: semLegenda, scales: { y: eixoInteiro, x: { grid: { display: false } } } }
  });

  new Chart(document.getElementById('chStatus'), {
    type: 'doughnut',
    data: { labels: d.status.labels, datasets: [{ data: d.status.values, backgroundColor: d.status.labels.map(function (l) { return corStatus[l]; }), borderWidth: 2, borderColor: '#fff' }] },
    options: { maintainAspectRatio: false, cutout: '60%', plugins: { legend: { position: 'right' } } }
  });

  new Chart(document.getElementById('chOrigem'), {
    type: 'bar',
    data: { labels: d.origem.labels, datasets: [{ data: d.origem.values, backgroundColor: '#2b4acb', borderRadius: 4 }] },
    options: { indexAxis: 'y', maintainAspectRatio: false, plugins: semLegenda, scales: { x: eixoInteiro, y: { grid: { display: false } } } }
  });
})();
