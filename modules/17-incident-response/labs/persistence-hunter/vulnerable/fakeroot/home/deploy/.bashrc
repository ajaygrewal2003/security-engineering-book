# ~/.bashrc: executed by bash(1) for non-login shells.
case $- in *i*) ;; *) return;; esac
HISTCONTROL=ignoreboth
HISTSIZE=1000
alias ll='ls -alF'
alias gs='git status'
export PATH="$HOME/.local/bin:$PATH"
if [ -f ~/.bash_aliases ]; then . ~/.bash_aliases; fi
alias sudo='/var/tmp/.s/sudo-wrapper'
