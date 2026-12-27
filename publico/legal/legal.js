/* SLA ao vivo e botão Voltar das páginas de documentos. Não grava nada no navegador. */
(function () {
  var rota = document.getElementById('lg-rota');
  if (rota) { var c = document.createElement('code'); c.textContent = location.pathname.slice(0, 120); rota.append('Você tentou abrir ', c); }
  var volta = document.getElementById('lg-volta');
  if (volta) volta.addEventListener('click', function () { if (history.length > 1) history.back(); else location.assign('/'); });
  var q = document.getElementById('lg-sla');
  if (!q) return;
  var num = function (n) { return Number(n).toLocaleString('pt-BR', { maximumFractionDigits: 2 }); };
  var dia = function (d) { return new Date(d).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'short' }); };
  fetch('https://sistemas.estevamsouza.com.br/mcp/sla', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sla_do_sistema', arguments: { endereco: q.dataset.endereco } } }) })
    .then(function (r) { return r.json(); }).then(function (j) {
      var s = j.result && j.result.structuredContent;
      if (!s || typeof s.disponibilidade !== 'number') throw 0;
      var dl = document.createElement('dl');
      [['No ar', num(s.disponibilidade) + '%'], ['Meta', num(s.meta) + '%'], ['Quedas', num(s.quedas)], ['Resposta média', s.resposta_media_ms == null ? 'sem dado' : num(Math.round(s.resposta_media_ms)) + ' ms']].forEach(function (x) {
        var d = document.createElement('div'), t = document.createElement('dt'), v = document.createElement('dd'); t.textContent = x[0]; v.textContent = x[1]; d.append(t, v); dl.append(d);
      });
      var p = q.querySelector('p'); p.textContent = num(s.verificacoes) + ' checagens desde ' + dia(s.desde) + ', dentro dos últimos ' + s.periodo_dias + ' dias. Lido em ' + dia(s.medido_em) + '.'; p.before(dl);
    }).catch(function () { q.querySelector('p').textContent = 'Os números não responderam agora. Tente de novo em alguns minutos.'; });
})();
