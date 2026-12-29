function toggleSidebar() {
  var sidebar = document.getElementById('sidebar');
  if (sidebar) {
    sidebar.classList.toggle('collapsed');
  }
}

function openCloseModal(id, falsePositive) {
  var fp = !!falsePositive;
  var labelEl = document.getElementById('modalCaseLabel');
  var formEl = document.getElementById('closeForm');
  var allowEl = document.getElementById('addAllowlist');
  var selectEl = document.querySelector('#closeForm select[name=resolution_status]');
  var modalEl = document.getElementById('closeModal');

  if (labelEl) {
    labelEl.textContent = '#' + id;
  }
  if (formEl) {
    formEl.action = '/incidents/' + id + '/close';
  }
  if (allowEl) {
    allowEl.checked = fp;
  }
  if (selectEl) {
    selectEl.value = fp ? 'Faux positif' : 'Vrai positif';
  }
  if (modalEl) {
    modalEl.style.display = 'flex';
  }
}

function closeCloseModal() {
  var modalEl = document.getElementById('closeModal');
  if (modalEl) {
    modalEl.style.display = 'none';
  }
}

document.addEventListener('click', function (event) {
  var modalEl = document.getElementById('closeModal');
  if (modalEl && event.target === modalEl) {
    closeCloseModal();
  }
});
