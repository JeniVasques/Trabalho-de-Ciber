
document.addEventListener('DOMContentLoaded', function () {
  // Confirmação antes de excluir
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.dataset.confirm)) e.preventDefault();
    });
  });

  // Troca de status direto na tabela
  document.querySelectorAll('select.auto-submit').forEach(function (s) {
    s.addEventListener('change', function () { s.form.submit(); });
  });

  // Botão imprimir do relatório
  var imp = document.getElementById('imprimir');
  if (imp) imp.addEventListener('click', function () { window.print(); });

  // CVSS v3 severidade sugerida
  var cvss = document.getElementById('cvss');
  var sev = document.getElementById('severidade');
  if (cvss && sev) {
    cvss.addEventListener('input', function () {
      var v = parseFloat(cvss.value.replace(',', '.'));
      if (isNaN(v) || v < 0 || v > 10) return;
      sev.value = v >= 9 ? 'Crítica' : v >= 7 ? 'Alta' : v >= 4 ? 'Média' : v > 0 ? 'Baixa' : 'Informativa';
    });
  }
});
