const preview = document.getElementById("preview");
preview.innerHTML = '<div class="tabs" style="display:none">Loading</div>';
const parts = /(\d+)-(\d+)/.exec(version);
