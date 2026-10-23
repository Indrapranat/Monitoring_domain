/*!
    * Start Bootstrap - SB Admin v7.0.7 (https://startbootstrap.com/template/sb-admin)
    * Copyright 2013-2023 Start Bootstrap
    * Licensed under MIT (https://github.com/StartBootstrap/startbootstrap-sb-admin/blob/master/LICENSE)
    */
    // 
// Scripts
// 

window.addEventListener('DOMContentLoaded', event => {

    // Toggle the side navigation
    const sidebarToggle = document.body.querySelector('#sidebarToggle');
    if (sidebarToggle) {
        // Uncomment Below to persist sidebar toggle between refreshes
        // if (localStorage.getItem('sb|sidebar-toggle') === 'true') {
        //     document.body.classList.toggle('sb-sidenav-toggled');
        // }
        sidebarToggle.addEventListener('click', event => {
            event.preventDefault();
            document.body.classList.toggle('sb-sidenav-toggled');
            localStorage.setItem('sb|sidebar-toggle', document.body.classList.contains('sb-sidenav-toggled'));
        });
    }
         // Auto-dismiss flash messages
    const flashMessages = document.querySelectorAll('.flash-message');
    console.log('Flash messages found:', flashMessages.length);
    
    flashMessages.forEach(message => {
        console.log('Processing flash message:', message);
        setTimeout(() => {
            message.classList.remove('show'); // Hilangkan class "show" untuk animasi fade-out
            console.log('Removed show class for:', message);
            setTimeout(() => {
                console.log('Removing message from DOM:', message);
                message.remove(); // Hapus elemen
            }, 500); // Animasi selesai
        }, 5000); // Timer 5 detik
    });

});
