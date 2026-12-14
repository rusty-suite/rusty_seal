//! Fonctions natives de Windows utilisées à la place des outils du système (PowerShell,
//! `icacls`) : leur lancement depuis une application fait réagir les antivirus.

pub mod acl;
pub mod crypt;
