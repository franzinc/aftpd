;; This software is Copyright (c) Franz Inc., 2001-2012.
;; Franz Inc. grants you the rights to distribute
;; and use this software as governed by the terms
;; of the Lisp Lesser GNU Public License
;; (http://opensource.franz.com/preamble.html),
;; known as the LLGPL.

(in-package :user)

(defvar *ftpd-version* "1.2.0")

;;; Security hardening notes (2026-12).  Summary of what was changed and
;;; why; details are in comments at each site.
;;;
;;;  - Restricted users: within-dir-p was a plain string-prefix test, so
;;;    a user restricted to /home/bob could reach /home/bobby.  It now
;;;    requires a "/" boundary.
;;;  - RNFR/RNTO, SITE CHMOD and STAT <file> passed the raw client string
;;;    to the OS instead of the bounds-checked canonical path.  The raw
;;;    string could differ (e.g. "~root/x" is expanded by ACL, and ".."
;;;    is resolved physically by the kernel but lexically by
;;;    make-full-path).  They now use the canonical path.
;;;  - Conversions (RETR foo.tar.gz) passed a client-chosen name to tar
;;;    etc., where a name starting with "-" became an option.  With GNU
;;;    tar 1.34, "RETR --files-from=LIST.tar" made tar archive the files
;;;    named in LIST (a file the client can upload), including files
;;;    outside a restricted user's area.  Which options are usable this
;;;    way depends on the program and version, so none may get through.
;;;    STAT <file> had the same problem with ls.  Arguments can no
;;;    longer start with "-".
;;;  - Anonymous login continued even when chroot() failed, giving the
;;;    anonymous user the whole file system.  It now disconnects.
;;;  - Privileges were only dropped with seteuid, so the real uid stayed
;;;    0.  Any code run in the session (including conversion programs and
;;;    anything they spawn) could get root back and escape the anonymous
;;;    chroot.  Privileges are now dropped permanently, unless
;;;    *retain-root-for-port-20* is set; active-mode data connections
;;;    then come from an unprivileged port instead of port 20.
;;;  - Logins to accounts with locked/empty password fields are refused,
;;;    and accounts listed in *denied-users* (default: root) can't log in.
;;;    Listing *anonymous-ftp-account* there disables anonymous FTP.
;;;  - Commands containing control characters (bare LF, NUL, ...) are
;;;    rejected, which stops log injection and NUL-truncated file names.
;;;    Leading spaces before a command are ignored, so " PASS x" is
;;;    parsed as PASS and its password masked in the log.
;;;  - PORT validates each number (0-255), PASV gives up after a bounded
;;;    number of tries, and each connection gets a fresh random state
;;;    (previously all children shared the parent's state, so PASV ports
;;;    were predictable).
;;;  - *maxusers* is also enforced when a client connects, not just at
;;;    PASS, so unauthenticated clients can't fork unlimited processes.
;;;    Zombie (exited, unreaped) sessions no longer count toward it.
;;;  - Message files (welcome.msg, .message) are read with a hard limit
;;;    on characters and lines, so a symlink to /dev/zero or a huge file
;;;    can't exhaust memory.
;;;  - The pids file is read with *read-eval* bound to nil.
;;;  - An unhandled error while processing PASS is logged without a
;;;    backtrace or condition text, which could contain the password.
;;;  - Defensive bounds: parse-list-args no longer calls subseq past the
;;;    end of the string for "LIST -l" (options without a path), and
;;;    hidden-file-p tolerates pathnames without a name.  Neither
;;;    actually crashed on ACL 11 (its subseq returns "" there, and
;;;    directory returns subdirectories with a name), but both relied on
;;;    behavior standard Common Lisp doesn't guarantee.
;;;
;;; Known remaining limitation: restricted-user confinement is lexical, so
;;; symbolic links inside a restricted user's tree can still point outside
;;; it.  Use chroot (as anonymous FTP does) where real confinement matters.

(eval-when (compile)
  (proclaim '(optimize (safety 1) (space 1) (speed 3) (debug 2))))

(eval-when (compile eval load)
  ;; upload errors indicate this is needed
  (require :disasm)
  (require :regexp)
  (require :efmacs)
  (require :osi)
  (use-package :excl.osi)
  ;; Needed for proper error reporting.
  (setf excl::*strict-probe-file* t))

(eval-when (compile)
  (if (shadow-passwd-supported-p)
      (push :shadow-passwd-supported-p *features*)))


;; Location of the configuration files (which one can use to 
;; override the rest of these parameters).
(defparameter *configfile* "/etc/aftpd.cl")

(eval-when (compile load eval)
  (defparameter *extra-files* '("ipaddr")))

(eval-when (compile)
  (dolist (source *extra-files*)
    (compile-file-if-needed
     (concatenate 'string source ".cl"))))

(eval-when (compile load eval)
  (dolist (file *extra-files*)
    (load (concatenate 'string file ".fasl")))
  (require :acldns))

(eval-when (compile load eval)
  (defparameter *extfcrlf* 
      (find-composed-external-format :e-crlf (crlf-base-ef :latin1))))

(defmacro with-umask ((newumask) &body body)
  (let ((oldumasksym (gensym)))
    `(let ((,oldumasksym (umask ,newumask)))
       (unwind-protect
	   (progn ,@body)
	 (umask ,oldumasksym)))))

(defclass client () 
  ((sock :initarg :sock :reader client-sock)
   (type :initform :ascii-nonprint :accessor client-type)
   (mode :initform :stream)
   (stru :initform :file)
   (logged-in :initform nil :accessor logged-in)
   (attempts :initform 0 :accessor attempts)
   (user :initform nil :accessor user)
   (pwent :initform nil :accessor pwent)
   (anonymous :initform nil :accessor anonymous)
   (pwd :accessor pwd)
   (addr :initform nil :accessor dataport-addr)
   (port :initform nil :accessor dataport-port)
   (pasv :initform nil :accessor pasv) ;; holds pasv server socket
   (open :initform nil :accessor dataport-open)
   (dsock :initform nil :accessor dataport-sock) ;; holds a connected socket
   (restart :initform 0 :accessor client-restart)
   (umask :initform *default-umask* :accessor client-umask)
   (rename-from :initform nil :accessor rename-from)
   (message-seen :initform (make-hash-table :test #'equal)
		 :accessor message-seen)
   (restricted :initform nil :accessor restricted)))

(defstruct cmd
  command
  implemented
  must-be-logged-in
  handler)
  
(defparameter *cmds* (make-hash-table :test #'equalp))

(dolist (entry 
	    '(;; Login
	      ("user" t nil cmd-user)
	      ("pass" t nil cmd-pass)
	      ("acct" nil nil nil)
	    
	      ;; Logout
	      ("rein" nil nil nil)
	      ("quit" t nil cmd-quit)

	      ;; Transfer parameters 
	      ("port" t t cmd-port)
	      ("pasv" t t cmd-pasv)
	      ("mode" t t cmd-mode)
	      ("type" t t cmd-type)
	      ("stru" t t cmd-stru)

	      ;; File action commands 
	      ("allo" t t cmd-allo)
	      ("rest" t t cmd-rest)
	      ("stor" t t cmd-stor)
	      ("stou" nil t nil)
	      ("retr" t t cmd-retr)
	      ("list" t t cmd-list)
	      ("nlst" t t cmd-nlst)
	      ("appe" t t cmd-appe)
	      ("rnfr" t t cmd-rnfr)
	      ("rnto" t t cmd-rnto)
	      ("dele" t t cmd-dele)
	      ("rmd" t t cmd-rmd)
	      ("xrmd" t t cmd-rmd)
	      ("mkd" t t cmd-mkd)
	      ("xmkd" t t cmd-mkd)
	      ("pwd" t t cmd-pwd)
	      ("xpwd" t t cmd-pwd)
	      ("abor" t t cmd-abor)
	      ("cwd" t t cmd-cwd)
	      ("xcwd" t t cmd-cwd)
	      ("cdup" t t cmd-cdup)
	      ("xcup" t t cmd-cdup)
	      ("smnt" nil nil nil)
	      ("mdtm" t t cmd-mdtm)
	      ("size" t t cmd-size)
	    
	      ;; Informational commands
	      ("syst" t t cmd-syst)
	      ("stat" t t cmd-stat)
	      ("help" t t cmd-help)
	    
	      ;; Miscellaneous commands
	      ("site" t t cmd-site)
	      ("noop" t t cmd-noop)))
  (setf (gethash (first entry) *cmds*)
    (make-cmd
     :command (first entry)
     :implemented (second entry)
     :must-be-logged-in (third entry)
     :handler (fourth entry))))

(defparameter *sitecmds*
    '(("chmod" . site-chmod)
      ("umask" . site-umask)
      ("utime" . site-utime)))

(defparameter *logstream* nil)
(defparameter *xferlogstream* nil)

(defun main-loop ()
  (let ((serv (socket:make-socket :connect :passive 
				  :local-host *interface*
				  :local-port *ftpport*
				  :reuse-address t)))
    (setq socket:*dns-mode* '(:acldns))
    (socket:configure-dns :auto t)
    (unwind-protect
	(loop
	  (let ((client (handler-case (socket:accept-connection serv)
			  (interrupt-signal () (exit))
			  (error () nil))))
	    (when client (spawn-client client serv))))
      ;; cleanup forms
      (close serv))))

(defmacro with-fork (pidsym parent-form child-form)
  `(let ((,pidsym (fork)))
     (cond
      ((< ,pidsym 0) (error "fork failed!"))
      ((> ,pidsym 0) ;; parent
       ,parent-form)
      ((= ,pidsym 0) ;; child
       ,child-form))))

;; In case I can't get a decent SIGCHLD handler.
(defmacro with-orphaned-child (&body body)
  (let ((pidsym (gensym))
	(pidsym2 (gensym)))
    `(with-fork ,pidsym
       ;; parent form
       (waitpid ,pidsym) ;; reap child
       ;; child form
       (with-fork ,pidsym2
	 ;; parent exits to orphan child.  (init will reap it)
	 (exit t :no-unwind t :quiet t)
	 ;; child does what it needs to do.
	 (progn
	   ,@body
	   (exit t :no-unwind t :quiet t))))))

(defun spawn-client (sock serv)
  (with-orphaned-child 
      (close serv) ;; child doesn't need it.
    (add-pid)
    (unwind-protect
	(ftpd-main sock)
      (ignore-errors (close sock :abort t))))
  ;; child never gets here.  Parent does.
  ;; main ftp server doesn't need this
  (close sock))

(defmacro with-pids-file ((stream-sym pids-list-sym) &body body)
  `(with-open-file (,stream-sym *pidsfile*
		    :if-exists :overwrite
		    :if-does-not-exist :create
		    :direction :io)
     (with-stream-lock (,stream-sym)
       ;; Never let the reader evaluate #. forms from the pids file.
       (let ((,pids-list-sym (let ((*read-eval* nil))
			       (read ,stream-sym nil nil))))
	 ,@body
	 (file-position ,stream-sym 0)
	 (format ,stream-sym "~A~%" ,pids-list-sym)))))
     
(defun add-pid ()
  (with-pids-file (f pids)
    (pushnew (getpid) pids)))

;; True if PID is a zombie (exited but not yet reaped).  Uses Linux's
;; /proc/<pid>/stat, whose third field is the state ("Z" for zombie);
;; the command name before it is in parentheses and may itself contain
;; spaces or ")", so the last ")" is searched for.  On systems without
;; /proc this returns nil, i.e. the old kill(pid, 0) behavior.
(defun zombie-process-p (pid)
  (ignore-errors
   (with-open-file (s (format nil "/proc/~D/stat" pid))
     (let* ((line (read-line s nil ""))
	    (rp (position #\) line :from-end t)))
       (and rp
	    (< (+ rp 2) (length line))
	    (char= (schar line (+ rp 2)) #\Z))))))

;; returns the number of active pids.
;; also updates the pids file w/ the active list.
;;
;; Session processes are orphaned (see with-orphaned-child) and are
;; reaped by init.  Where nothing reaps them (e.g. a container whose
;; PID 1 isn't an init), finished sessions stay zombies, and kill(pid,
;; 0) succeeds on a zombie.  Without the zombie test, the dead sessions
;; would count against *maxusers* and, after that many connections,
;; every client would be refused.
(defun probe-pids-file ()
  (let (active)
    (with-pids-file (f pids)
      (dolist (pid pids)
	(when (and (handler-case (kill pid 0)
		     (error () nil))
		   (not (zombie-process-p pid)))
	  (push pid active)))
      (setf pids active))
    (length active)))

;;;  Logging

(defconstant *log-open-flags*
    (logior *o-wronly* *o-append* *o-creat*))

(defun open-logs ()
  (setf *logstream*
    (if* *debug*
       then *standard-output*
       else (os-open *logfile* *log-open-flags* #o600)))
  (setf *xferlogstream*
    (if* *debug*
       then *standard-output*
       else (os-open *xferlog* *log-open-flags* #o0600))))

(defun close-logs ()
  (when (not *debug*)
    (close *logstream*)
    (close *xferlogstream*)))

(defmacro with-open-logs (() &body body)
  `(progn
     (open-logs)
     (unwind-protect (progn ,@body)
       (ignore-errors (close-logs)))))

(defun ftp-log (&rest args)
  (format *logstream* "~A [~D]: ~?"
	  (ctime)
	  (getpid)
	  (first args)
	  (rest args))
  (force-output *logstream*))

(defun ftp-log-client (client format &rest args)
  (apply #'ftp-log
	  (concatenate 'string "~a: " format) 
	  (socket:ipaddr-to-dotted (socket:remote-host (client-sock client)))
	  args))

(defun xfer-log (client fullpath direction bytes)
  (format *xferlogstream* 
	  "(~A ~A ~S ~S ~D ~S) ;; ~A ~A ~%"
	  (get-universal-time)
	  (socket:remote-host (client-sock client))
	  fullpath
	  direction
	  bytes
	  (if (anonymous client)
	      (anonymous client)
	    (user client))
	  (socket:ipaddr-to-dotted (socket:remote-host (client-sock client)))
	  (ctime))
  (force-output *xferlogstream*))

;;;

(defparameter *outlinestream* 'outlinestream-not-bound)

;; True while a command whose arguments must not be logged (PASS) is
;; being handled.  Bound in dispatch-cmd, read by the error handler in
;; ftpd-main.
(defvar *sensitive-command* nil)

;; never call outline w/ a first argument that is anything
;; but a format string.  This macro checks for that situation
;; to be safe.
(defmacro outline (format-string &rest args)
  (let ((ressym (gensym)))
    (when (not (stringp format-string))
      (error "Crikey, format-string is not a string constant: ~s."
	     format-string))
    `(let ((,ressym (format nil ,format-string ,@args)))
       (if (eq *debug* :verbose)
	   (ftp-log "~A~%" ,ressym))
       (write-string ,ressym *outlinestream*)
       (write-char #\return *outlinestream*)
       (write-char #\newline *outlinestream*)
       (force-output *outlinestream*))))

;;; 

(defun spawn-command (cmdvec &key env)
  (if (not (vectorp cmdvec))
      (error "Ack!! non-vector passed to spawn-command"))
  (multiple-value-bind (stdout stderr pid)
      (run-shell-command cmdvec
			 :input "/dev/null"
			 :output :stream
			 :error-output :stream
			 :environment env
			 :wait nil)
    (mp:process-run-function "stderr reader" 'stderr-reader stderr)
    (values stdout pid)))

(defun stderr-reader (stderr)
  (unwind-protect
      (let (line)
	(while (setf line (read-line stderr nil nil))
	       (ftp-log "~A~%" line)))
    (ignore-errors (close stderr))))

(defmacro with-external-command ((streamvar cmdvec &key env) &body body)
  (let ((pidvar (gensym)))
    `(multiple-value-bind (,streamvar ,pidvar) 
	 (spawn-command ,cmdvec :env ,env)
       (unwind-protect (progn ,@body)
	 (close ,streamvar)
	 (sys:reap-os-subprocess :pid ,pidvar)))))

;;;

(defconstant *telnetIAC* 255)
;;(defconstant *telnetIP* 244)
;;(defconstant *telnetSynch* 242)

(defparameter *maxline* 5000)

(defun get-request (client)
  (let ((sock (client-sock client))
	(buffer (make-string *maxline*))
	(pos 0)
	lastchar
	gotiac
	longline
	char)
    (mp:with-timeout (*idletimeout* :timeout)
      (loop
	(if (>= pos *maxline*)
	    (progn
	      (setf longline t)
	      (setf pos 0)))

	(setf char 
	  (handler-case (read-char sock)
	    (error ()
	      nil)))

	(if (null char)
	    (return :eof))
	
	(if (and (char= char #\newline) (eq lastchar #\return))
	    (return
	      (cond
	       (longline :line-too-long)
	       ;; Reject control characters (bare LF, NUL, ESC, DEL...)
	       ;; anywhere in the command.  They allow log injection and
	       ;; NUL-truncated file names, and no FTP command needs them.
	       ((find-if #'(lambda (c)
			     (let ((code (char-code c)))
			       (or (< code 32) (= code 127))))
			 buffer :end (1- pos))
		:bad-characters)
	       (t (subseq buffer 0 (1- pos))))))

	;;; XXX -- telnet sequences.  Stripped and ignored.
	;;; XXX -- (two-byte sequences, only)
	(if* gotiac
	   then
		(setf gotiac nil)
		(if (= (char-code char) *telnetIAC*)
		    (progn
		      ;; escaped #xff
		      (setf (schar buffer pos) char)
		      (incf pos)
		      (setf lastchar char)))
	   else
		(if (= (char-code char) *telnetIAC*)
		    (setf gotiac t)
		  (progn
		    ;; Regular stuff
		    (setf (schar buffer pos) char)
		    (incf pos)
		    (setf lastchar char))))))))

(defun ftpd-main (sock)
  ;; Load latest configuration
  (load-config-file)
  
  ;; Freshen log stream (to allow for log rotation).
  (close-logs)
  
  (with-open-logs ()
    
    ;; Each connection should have its own random state (used by
    ;; the PASV command to generate port numbers.
    ;; The result must be installed in *random-state*; previously it
    ;; was discarded, so every child used a copy of the parent's state
    ;; and chose the same, predictable sequence of PASV ports.
    (setq *random-state* (make-random-state t))

    (let ((client (make-instance 'client :sock sock))
	  (*outlinestream* sock)
	  (*locale* (find-locale :c))
	  (*print-pretty* nil))

      (ftp-log-client client "Connected~%")

      (handler-bind 
	  ;; FIXME: Don't backtrace on socket errors
	  ((error #'(lambda (e) 
		      (if* *sensitive-command*
			 then ;; The backtrace shows function arguments
			      ;; (cmd-pass's includes the cleartext
			      ;; password), and the condition's text may
			      ;; print them too.  Log only the type.
			      (ftp-log-client 
			       client
			       "Unhandled error (~s) during PASS; ~
backtrace suppressed to keep the password out of the log~%"
			       (type-of e))
			 else
			      (let ((backtrace 
				     (with-output-to-string (s)
				       (format s "Unhandled error: ~a~%" e)
				       (format s "Backtrace:~%")
				       (top-level.debug:zoom s :count nil :all t))))
				(ftp-log-client client "~a~%" backtrace)))
		      (return-from ftpd-main))))
	
	(umask (client-umask client))

	;; Enforce the connection limit before login, too.  Otherwise
	;; unauthenticated clients can fork an unlimited number of server
	;; processes (each one a full Lisp image).  The count includes
	;; this process, hence `>'.  (Inside the handler-bind so that an
	;; error here is logged and ends the session cleanly.)
	(when *maxusers*
	  (let ((numclients (probe-pids-file)))
	    (when (> numclients *maxusers*)
	      (ftp-log-client client "Connection limit (~D) exceeded.~%"
			      *maxusers*)
	      ;; Send *toomanymsg* first, as "421-" continuation lines,
	      ;; like the check in cmd-pass does.  This check uses the
	      ;; same count and runs first, so it is normally the one that
	      ;; fires; without this the configured message would
	      ;; effectively never be shown.
	      (ignore-errors
	       (dump-msg client "421" *toomanymsg*)
	       (outline "421 Connection limit exceeded; try again later."))
	      (return-from ftpd-main))))

	(outline "220 ~A" *banner*)
	(loop
	  (let ((req (get-request client)))
	    (if (eq req :eof)
		(return (cleanup client "Disconnected")))
	    (if* (eq req :timeout)
	       then
		    (ignore-errors ;; in case the connection disappeared
		     (outline "421 Timeout: closing control connection."))
		    (return (cleanup client "Timeout")))
	    (cond
	     ((eq req :line-too-long)
	      (outline "500 Command line too long! Request ignored"))
	     ((eq req :bad-characters)
	      ;; Don't log the line itself: it is what we refuse to log.
	      (ftp-log-client client "Command with control characters rejected~%")
	      (outline "500 Invalid characters in command. Request ignored"))
	     ((eq (dispatch-cmd client req) :quit)
	      (return (cleanup client "QUIT"))))))))))
  
(defun dispatch-cmd (client cmdstring)
  (block nil
    ;; Per RFC 959 a command line starts with the command code, so no
    ;; legitimate command begins with a space.  Strip leading spaces
    ;; once, here, so that " PASS secret" is parsed as PASS (and its
    ;; password masked in the log below) instead of being rejected and
    ;; logged verbatim.  Only leading spaces: everything after the first
    ;; separator is the argument, and a password or file name may
    ;; legitimately begin or end with a space.
    (setf cmdstring (string-left-trim " " cmdstring))
    (let ((spacepos (position #\space cmdstring))
	  cmdname
	  entry)
      (if (null spacepos)
	  (setf cmdname cmdstring)
	(setf cmdname (subseq cmdstring 0 spacepos)))

      ;; Mask passwords.  This runs before the *cmds* lookup, but an
      ;; exact match on cmdname is still enough: leading spaces were
      ;; stripped above, so a PASS command always parses to cmdname
      ;; "pass".  A line like "PASSX secret" isn't a PASS command, is
      ;; logged as is and gets a 500; the client mistyped it.
      (if (and (not (anonymous client))
	       (equalp cmdname "pass"))
	  (ftp-log-client client "PASS XXXXXX~%")
	(ftp-log-client client "~A~%" cmdstring))
      
      (setf entry (gethash cmdname *cmds*))
      (if (null entry)
	  (return (outline "500 '~A': command not understood." cmdstring)))
      (if (not (cmd-implemented entry))
	  (return (outline "502 ~A command not implemented." cmdname)))
      (if (and (cmd-must-be-logged-in entry)
	       (not (logged-in client)))
	  (return (outline "530 Please login with USER and PASS.")))
      ;; Mark PASS as sensitive for the duration of its handler, so the
      ;; error handler in ftpd-main won't log a backtrace (see there).
      ;; Only PASS's frames hold the password: once cmd-pass returns,
      ;; nothing on the stack refers to it, so later errors are safe to
      ;; backtrace.
      ;; An exact (case-insensitive) match is enough here: by this point
      ;; cmdname has been found in *cmds*, so it is exactly one of the
      ;; known command names, and only PASS matches.  Anything merely
      ;; starting with "PASS" (e.g. "PASSX secret") was rejected with a
      ;; 500 above, and the 500/502/530 replies and the log line can't
      ;; produce a backtrace.  Other handlers never receive a password.
      (let ((*sensitive-command* (equalp cmdname "pass")))
	(funcall (cmd-handler entry) client 
		 (if spacepos
		     (subseq cmdstring (1+ spacepos))
		   ""))))))

(defun cleanup (client reason)
  (ftp-log-client client "Disconnected (~a).~%" reason)
  (cleanup-data-connection client))

(defmacro with-root-privs (() &body body)
  (let ((oldidsym (gensym)))
    `(let ((,oldidsym (geteuid)))
       (seteuid 0)
       (unwind-protect
	   (progn ,@body)
	 (seteuid ,oldidsym)))))

(defun ftp-chdir (dir)
  (handler-case (setq *default-pathname-defaults* (pathname (chdir dir)))
    (error (c)
      (ftp-log "chdir ~s failed: ~a~%" dir c)
      nil)))

(defun cmd-quit (client cmdtail)
  (declare (ignore cmdtail client))
  (outline "221 Goodbye.")
  :quit)

(defun cmd-user (client user)
  (block nil
    (if (logged-in client)
	(return (outline "530 Already logged in.")))

    (setf (anonymous client) nil)
    
    (if (and (member user *anonymous-ftp-names* :test #'equalp)
	     (lookup-account *anonymous-ftp-account*))
	(progn
	  (setf user *anonymous-ftp-account*)
	  (setf (anonymous client) t)))
    
    (setf (user client) user)
    
    (setf (pwent client) (lookup-account user))
    ;; XXX - Doesn't allow no-password logins.
    (if (anonymous client)
	(outline 
	 "331 Guest login ok, send your complete e-mail address as password.")
      (outline "331 Password required for ~A." user))))

(defun lookup-account (user)
  (block nil
    (let ((pwent (getpwnam user)))
      (if (null pwent)
	  (return nil))
      #+shadow-passwd-supported-p
      (if (string= (pwent-passwd pwent) "x")
	  (let ((spent (getspnam user)))
	    (if spent
		(setf (pwent-passwd pwent) (spwd-passwd spent)))))
      pwent)))

(defun cmd-pass (client pass)
  (block nil
    (let ((pwent (pwent client))
	  (numclients (probe-pids-file)))
      (if (logged-in client)
	  (return (outline "530 Already logged in.")))
      (if (null (user client))
	  (return (outline "503 Login with USER first.")))

      (if* (and *maxusers* (> numclients *maxusers*))
	 then
	      (dump-msg client "530" *toomanymsg*)
	      (outline "530 Connection limit exceeded.")
	      (ftp-log-client client "Connection limit (~D) exceeded.~%" *maxusers*)
	      (return :quit))
      
      ;; The denied check must come before the anonymous branch: for an
      ;; anonymous login (user client) is *anonymous-ftp-account*, and
      ;; listing that account in *denied-users* disables anonymous FTP
      ;; (as config.cl documents).  A denied anonymous login falls
      ;; through to the failure branch below.
      (if* (and (anonymous client)
		(not (member (user client) *denied-users* :test #'string=)))
	 then (setf (anonymous client) pass)
       elseif (or (null pwent) ;; unknown user
		  ;; Accounts in *denied-users* (e.g. root) may never log
		  ;; in.  This fails exactly like a bad password, so the
		  ;; response doesn't reveal which accounts are denied.
		  (member (user client) *denied-users* :test #'string=)
		  ;; or not in test mode and password doesn't check out
		  (and (not *test*)
		       ;; FIXME: Add PAM support
		       (not (password-matches-p pass (pwent-passwd pwent)))))
	 then (ftp-log-client client "Login failed for user ~s~%" (user client))
	      (setf (user client) nil)
	      (setf (anonymous client) nil)
	      (setf (pwent client) nil)		  
	      (sleep *badpwdelay*)
	      (outline "530 Login incorrect.")
	      (incf (attempts client))
	      (return (if (>= (attempts client) *max-password-attempts*) :quit)))
      
      ;; Good to go

      ;; Successful authentication
      (ftp-log-client client "Login successful for user ~s~%" (user client))
      (setf (pwd client) (pwent-dir pwent))

      (if* (anonymous client)
	 then ;; anonymous-setup returns nil if chdir/chroot failed (it
	      ;; has already sent a 421).  Previously the return value was
	      ;; ignored, and the login went ahead outside the chroot,
	      ;; giving the anonymous user the whole file system.
	      (when (null (anonymous-setup client))
		(return :quit))
	 else ;; If *restricted-users* is 't', then all users are
	      ;; restricted except for those in the *unrestricted-users*
	      ;; list.   Otherwise, a user is restricted if he/she is
	      ;; listed in *restricted-users*.
	      
	      (if* (eq *restricted-users* t)
		 then (if (member (user client) *unrestricted-users*
				  :test #'string=)
			  (setf (restricted client) nil)
			(setf (restricted client) t))
		 else (if (member (user client) *restricted-users*
				  :test #'string=)
			  (setf (restricted client) t))))
      
      (when (not *test*)
	;; Set up
	(handler-case (drop-privileges (user client) pwent)
	  (error (c)
	    (ftp-log-client client "Failed to drop privileges to ~s: ~a~%"
			    (user client) c)
	    (outline "421 Local configuration error.")
	    (return :quit))))
      
      (when (null (ftp-chdir (pwent-dir pwent)))
	(ftp-log-client client "Failed to chdir(~A)~%" (pwent-dir pwent))
	    
	;; Anonymous/restricted users have no alternative
	(when (or (anonymous client) (restricted client))
	  (outline "421 Local configuration error.")
	  (return :quit))
	    
	(if* (not (ftp-chdir "/"))
	   then (ftp-log-client client "Failed to chdir(/)~%")
		(outline "421 Local configuration error.")
		(return :quit)
	   else (setf (pwent-dir pwent) "/")
		(outline "230-No directory! Logging in with home=/")))

      (setf (logged-in client) t)
      (cleanup-data-connection client) 
      (dump-msg client "230" *welcome-msg-file*)
      (outline "230 User ~A logged in." (user client)))))

;; Returns true if PASS (the cleartext password) matches HASH (the
;; passwd/shadow password field).  Refuses outright when HASH can't be
;; a real crypt() result: empty (a password-less account would accept
;; anything), "x" (shadow entry missing), "!..." or "*..." (locked or
;; disabled accounts), or too short to hold a salt.  Without this, the
;; result depended on how the system's crypt() treats such salts.  A
;; nil result from crypt (which it returns on error) never matches.
(defun password-matches-p (pass hash)
  (and (stringp hash)
       ;; Rejects "" and "x" (and anything else too short for a salt).
       (>= (length hash) 2)
       (not (member (schar hash 0) '(#\! #\*)))
       (let ((crypted (crypt pass hash)))
	 (and (stringp crypted)
	      (string= hash crypted)))))

;; Switch to the logged-in user's uid/gid and supplementary groups.
;; Signals an error on any failure; the caller then disconnects.
;;
;; By default this is permanent (setgid/setuid set the real, effective
;; and saved ids), so nothing running in this process or its children
;; can become root again.  This matters because the session runs
;; external programs (conversions, ls), and because root can break out
;; of the anonymous chroot.  The old behavior (seteuid only, keeping
;; real uid 0 so that active-mode data connections could bind port 20)
;; is available by setting *retain-root-for-port-20*, at that cost.
(defun drop-privileges (user pwent)
  (let ((uid (pwent-uid pwent))
	(gid (pwent-gid pwent)))
    (if* *retain-root-for-port-20*
       then (setegid gid)
	    (initgroups user gid)
	    (seteuid uid)
       else ;; Needs root, so it must come before setgid/setuid.
	    (initgroups user gid)
	    (setgid gid)
	    (setuid uid)
	    ;; Check that the drop really happened and can't be undone.
	    (when (not (and (= (getuid) uid) (= (geteuid) uid)
			    (= (getgid) gid) (= (getegid) gid)))
	      (error "uid/gid not changed as expected"))
	    (when (and (/= uid 0)
		       (ignore-errors (seteuid 0) t))
	      (error "was able to regain root after setuid(~D)" uid)))))

(defun anonymous-setup (client)
  (block nil
    (let ((pwent (pwent client)))
      (if (null (ftp-chdir (pwent-dir pwent)))
	  (progn
	    (ftp-log-client client "Failed to chdir(~A)~%" (pwent-dir pwent))
	    (outline "421 Local configuration error.")
	    (return nil)))
      (handler-case (chroot (pwent-dir pwent))
	(error (c)
	  (ftp-log-client client "Failed to chroot(~a): ~a~%" (pwent-dir pwent) c)
	  (outline "421 Local configuration error.")
	  (return nil)))
      (setf (pwent-dir pwent) "/")
      (setf (pwd client) "/")
      t)))

(defmacro ftp-with-open-file ((streamsym errsym path &rest rest) &body body)
  `(let (,errsym)
     (declare (ignore-if-unused ,errsym))
     (let ((,streamsym 
	    (handler-case (open ,path ,@rest)
	      (file-error (c)
		(setf ,errsym (excl::syscall-error-errno c))
		nil))))
       (unwind-protect (progn ,@body)
	 (if ,streamsym
	     (close ,streamsym))))))

;; Limits on message files (welcome.msg, .message, *toomanymsg*).
;; Users control these files in their own directories, and a symlink to
;; /dev/zero, or a huge file, would otherwise make read-line consume
;; unbounded memory.
;;
;; The limit is enforced on the read itself: at most *max-message-bytes*
;; characters are read and then split into lines.  Checks on the path
;; (file type, stat size) can't enforce it: the file can be swapped
;; between the check and the open, and devices report a length of 0.
(defparameter *max-message-bytes* 65536)
(defparameter *max-message-lines* 200)

(defun dump-msg (client code file)
  (declare (ignore client))
  (block nil
    (if (or (null file)
	    (null (probe-file file))
	    ;; Only plain files (no devices, FIFOs or directories).  This
	    ;; is a convenience filter, not the memory bound (see above).
	    ;; It does keep the common case of a FIFO from blocking the
	    ;; open, but a FIFO swapped in after this check can still make
	    ;; the open wait for a writer; that stalls only this session.
	    (not (eq :file (excl::filesys-type file))))
	(return))
    (ftp-with-open-file
     (f errno file)
     (when f
       (let* ((buf (make-string *max-message-bytes*))
	      (end (read-sequence buf f))
	      (start 0)
	      (count 0))
	 (while (and (< start end)
		     (< count *max-message-lines*))
	   (let ((nl (or (position #\newline buf :start start :end end)
			 end)))
	     (outline "~A-~A" code (subseq buf start nl))
	     (incf count)
	     (setf start (1+ nl)))))))))


(defun cmd-pwd (client cmdtail)
  (declare (ignore cmdtail))
  (outline "257 \"~A\" is current directory."
	   (pwd client)))

(defun cmd-noop (client cmdtail)
  (declare (ignore client cmdtail))
  (outline "200 NOOP command successful."))

(defun cmd-port (client cmdtail)
  (block nil
    (multiple-value-bind (matched whole a b c d e f)
	(match-regexp 
	 "\\([0-9]+\\),\\([0-9]+\\),\\([0-9]+\\),\\([0-9]+\\),\\([0-9]+\\),\\([0-9]+\\)"
	 cmdtail)
      (declare (ignore whole))
      (if (not matched)
	  (return (outline "500 'PORT ~A': command not understood." cmdtail)))
      (setf a (parse-integer a))
      (setf b (parse-integer b))
      (setf c (parse-integer c))
      (setf d (parse-integer d))
      (setf e (parse-integer e))
      (setf f (parse-integer f))
      ;; Each field is one byte.  Without this, e.g. "1,2,3,4,1000,0"
      ;; produced a port number above 65535.
      (if (notevery #'(lambda (n) (<= 0 n 255)) (list a b c d e f))
	  (return (outline "501 Illegal PORT Command")))
      (let ((addr (logior (ash a 24) (ash b 16) (ash c 8) d))
	    (port (logior (ash e 8) f)))
	(if (or (not (= addr (socket:remote-host (client-sock client))))
		(< port 1024))
	    (return
	      (progn
		(ftp-log-client client "Tried to set PORT ~A:~A~%"
			 (socket:ipaddr-to-dotted addr)
			 port)
		(outline "500 Illegal PORT Command"))))
	(cleanup-data-connection client)
	(setf (dataport-addr client) addr)
	(setf (dataport-port client) port)
	(setf (pasv client) nil)
	(outline "200 PORT command successful.")))))

;; Maximum number of random ports cmd-pasv tries before giving up.
(defparameter *pasv-max-tries* 100)

(defun cmd-pasv (client cmdtail)
  (declare (ignore cmdtail))
  (cleanup-data-connection client)
  (let (port sock (tries 0))
    (while (null sock)
      ;; Bounded, so a full port range can't make this loop forever.
      (when (>= tries *pasv-max-tries*)
	(ftp-log-client client "PASV: no free port after ~D tries~%" tries)
	(return-from cmd-pasv
	  (outline "425 Can't open passive connection.")))
      (incf tries)
      (setf port
	(+ (car *pasvrange*)
	   (random (1+ (- (cdr *pasvrange*) (car *pasvrange*))))))
      (handler-case (setf sock (socket:make-socket
				:type :hiper
				:connect :passive
				:local-host (socket:local-host (client-sock client))
				:local-port port))
	(socket-error (c)
	  ;; `error', not `signal': if nothing handled a re-signalled
	  ;; condition, `signal' returned nil and the loop kept going.
	  (if (not (eq (stream-error-identifier c) :address-in-use))
	      (error c)
	    nil))))
    (setf (pasv client) sock)
    (let ((addr (get-passive-ip-addr client)))
      (outline "227 Entering Passive Mode (~D,~D,~D,~D,~D,~D)"
	       (logand (ash addr -24) #xff)
	       (logand (ash addr -16) #xff)
	       (logand (ash addr -8) #xff)
	       (logand addr #xff)
	       (logand (ash port -8) #xff)
	       (logand port #xff)))))
  
(defun get-passive-ip-addr (client)
  (let ((net (best-network-match (socket:remote-host (client-sock client))
				 (mapcar #'car *pasvipaddrs*))))
    (if (null net)
	(socket:local-host (client-sock client))
      (cdr (assoc net *pasvipaddrs* :test #'eq)))))
  
(defun cmd-type (client cmdtail)
  (block nil
    (let ((params (delimited-string-to-list cmdtail " ")))
      (cond
       ((or (equalp cmdtail "i") (equalp cmdtail "image"))
	(setf (client-type client) :image)
	(outline "200 Type set to I."))
       ((equalp cmdtail "e")
	(outline "504 Type E not implemented."))
       ((or (equalp (first params) "a") (equalp (first params) "ascii"))
	(if (and (second params) 
		 (not (equalp (second params) "n")))
	    (return (outline "504 Form must be N.")))
	(setf (client-type client) :ascii-nonprint)
	(outline "200 Type set to A."))
       ((equalp (first params) "l")
	(if (and (second params) 
		 (not (string= (second params) "8")))
	    (return (outline "504 Byte size must be 8.")))
	(setf (client-type client) :local)
	(outline "200 Type set to L (byte size 8)."))
       (t
	(outline "500 'TYPE ~A': command not understood." cmdtail))))))

(defun cmd-stru (client cmdtail)
  (declare (ignore client))
  (if (not (member cmdtail '("f" "r" "p") :test #'equalp))
      (outline "500 'STRU ~A': command not understood." cmdtail)
    (if (not (equalp cmdtail "f"))
	(outline "504 Unimplemented STRU type.")
      (outline "200 STRU F ok."))))

(defun cmd-mode (client cmdtail)
  (declare (ignore client))
  (if (not (member cmdtail '("s" "b" "c") :test #'equalp))
      (outline "500 'MODE ~A': command not understood." cmdtail)
    (if (not (equalp cmdtail "s"))
	(outline "504 Unimplemented MODE type.")
      (outline "200 MODE S ok."))))

(defun cmd-rest (client cmdtail)
  (block nil
    (let ((point (ignore-errors (parse-integer cmdtail))))
      (if (null point)
	  (return (outline "500 'REST ~A: command not understood." cmdtail)))
      (if (< point 0)
	  (return (outline "501 'REST ~A: invalid parameter." cmdtail)))
      (setf (client-restart client) point)
      (outline "350 Restarting at ~D. Send STOR or RETR to initiate transfer."
	       point))))

(defun cmd-allo (client cmdtail)
  (declare (ignore client cmdtail))
  (outline "202 ALLO command ignored."))

;; XXX -- pretty useless since asynchronous requests aren't supported.
(defun cmd-abor (client cmdtail)
  (declare (ignore cmdtail))
  (cleanup-data-connection client)
  (outline "225 ABOR command successful."))
  

(defun data-connection-prepared-p (client)
  (or (dataport-addr client)
      (pasv client)))

(defun cleanup-data-connection (client)
  (when (dataport-open client)
    (ignore-errors (close (dataport-sock client)))
    (setf (dataport-sock client) nil)
    (setf (dataport-open client) nil))
  
  (when (pasv client)
    (ignore-errors (close (pasv client)))
    (setf (pasv client) nil))
  
  (setf (dataport-addr client) nil)
  (setf (dataport-port client) nil))


;; Drops connections made by other hosts.
(defun accept-pasv-connection-from-client (client)
  (loop
    (let ((newsock (ignore-errors (socket:accept-connection (pasv client)))))
      (if newsock
	  (if (not (= (socket:remote-host newsock)
		      (socket:remote-host (client-sock client))))
	      (progn
		(ftp-log
		 "Non-client connection to PASV port ~A:~A made by ~A.~%"
		 (socket:ipaddr-to-dotted 
		  (socket:local-host (client-sock client)))
		 (socket:local-port (pasv client))
		 (socket:ipaddr-to-dotted
		  (socket:remote-host newsock)))
		(ignore-errors (close newsock)))
	    (return newsock))))))

;; This is covered by the with-timeout in establish-data-connection
;; If *retain-root-for-port-20* is nil (the default), the process has
;; permanently given up root (see drop-privileges), so it can't bind
;; port 20.  The connection is then made from an unprivileged port
;; chosen by the kernel, which clients accept.
(defun make-active-connection (client)
  (handler-case
      (if* *retain-root-for-port-20*
	 then (with-root-privs ()
		(socket:make-socket
		 :remote-host (dataport-addr client)
		 :remote-port (dataport-port client)
		 :local-host (socket:local-host (client-sock client))
		 :local-port *ftpdataport*
		 :reuse-address t
		 :type :hiper))
	 else (socket:make-socket
	       :remote-host (dataport-addr client)
	       :remote-port (dataport-port client)
	       :local-host (socket:local-host (client-sock client))
	       :type :hiper))
    (error (c)
      (ftp-log-client client "make-active-connection: make-socket failed; ~A~%" c)
      nil)))

(defun establish-data-connection (client)
  (block nil
    (setf (dataport-sock client)
      (mp:with-timeout (*connecttimeout* :timeout)
	(if (pasv client)
	    (accept-pasv-connection-from-client client)
	  (make-active-connection client))))
    (if (null (dataport-sock client))
	(progn
	  (outline "425 Can't open data connection.")
	  (return nil)))
    (if (eq (dataport-sock client) :timeout)
	(progn
	  (outline "425 Can't open data connection.  Timed out.")
	  (return nil)))

    (socket:socket-control 
     (dataport-sock client)
     :read-timeout *transfertimeout*
     :write-timeout *transfertimeout*)
    
    (setf (dataport-open client) t)))

(defun cmd-retr (client file)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))

      (if (and (restricted client)
	       (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))

      (if (null (data-connection-prepared-p client))
	  (return (outline "452 No data connection has been prepared.")))
      
      (if (not (probe-file fullpath))
	  (multiple-value-bind (conv realname)
	      (conversion-match file)
	    (if conv
		;; The argument given to the conversion program:
		;;  - a plain name in the current directory is passed as
		;;    is (so archives keep their usual relative layout),
		;;    but never starting with "-" (see safe-command-arg);
		;;  - anything with a "/" is replaced by the canonical,
		;;    bounds-checked absolute path, because the kernel
		;;    resolves ".." physically, not lexically like
		;;    make-full-path.
		(let ((realfull (make-full-path (pwd client) realname)))
		  (if (and (restricted client)
			   (out-of-bounds-p client realfull))
		      (return (outline "550 ~A: Permission denied." file)))
		  (return (start-conversion
			   client conv
			   (if (find #\/ realname)
			       realfull
			     (safe-command-arg realname))))))
	    (return (outline "550 ~A: No such file or directory." file))))

      (if (not (eq :file (excl::filesys-type fullpath)))
	  (return (outline "550 ~A: not a plain file." file)))	   
      
      (ftp-with-open-file 
       (f errno fullpath)
       (if (null f)
	   (return (outline "550 ~A: ~A" file (strerror errno))))

       ;; XXX -- this is only correct for binary files.
       (let ((res (ignore-errors 
		   (file-position f (client-restart client)))))
	 (setf (client-restart client) 0)
	 (if (null res)
	     (return (outline "550 ~A: RETR (with REST) failed." file))))
		    
       (transmit-stream client f fullpath)))))
    
;; This should be called after 'path' has been verified not to exist.
(defun conversion-match (path)
  (let ((pathlen (length path))
	ext
	extlen)
    (dolist (extcons *conversions*)
      (setf ext (car extcons))
      (setf extlen (length ext))
      (if (and (> pathlen extlen)
	       (string= (subseq path (- pathlen extlen)) ext))
	  (return (values (cdr extcons)
			  (subseq path 0 (- pathlen extlen))))))))

;; Make PATH safe to pass as a file argument to an external program:
;; it must not start with "-", or the program reads it as an option.
;; (For example, with GNU tar 1.34, RETR "--files-from=LIST.tar" made tar
;; archive the files named in LIST, wherever they were.)  Prefixing "./"
;; names the same file.  This is used instead
;; of "--" because conversion programs are configurable and not all of
;; them understand "--".
(defun safe-command-arg (path)
  (if (and (plusp (length path))
	   (char= (schar path 0) #\-))
      (concatenate 'string "./" path)
    path))

;; FILE must already be safe (see safe-command-arg and cmd-retr).
(defun start-conversion (client conversionvec file)
  (block nil
    (if (not (eq (client-type client) :image))
	(return 
	  (outline "~
550 This is a BINARY file, using ASCII mode to transfer will corrupt it.")))
    (if (not (= 0 (client-restart client)))
	(return
	  (outline "550 REST not allowed with conversions.")))
    (let ((cmdvec (concatenate 'vector 
		    (vector (aref conversionvec 0)) ;; duplicate first entry
		    conversionvec
		    (vector file))))
      (with-external-command (stream cmdvec)
	(transmit-stream client stream (aref cmdvec 0))))))

(defun transmit-stream (client stream name) 
  (block nil
    (if (null (establish-data-connection client))
	(return))
    
    (outline "150 Opening ~A mode data connection for ~A."
	     (if (eq (client-type client) :image)
		 "BINARY" "ASCII")
	     name)

    (if (handler-case (dump-file client stream)
	  (socket-error (c)
	    (if (or (eq (stream-error-identifier c) :read-timeout)
		    (eq (stream-error-identifier c) :write-timeout))
		(outline "426 Data transfer timeout.")
	      (outline "426 Data connection: Broken pipe."))
	    nil)
	  (error (c)
	    (let ((*print-pretty* nil))
	      (outline "426 Error: ~A"
		       (substitute #\space #\newline (format nil "~A" c))))
	    nil))
	(outline "226 Transfer complete."))

    (xfer-log client name :retr 
	      (excl::socket-bytes-written (dataport-sock client)))
    
    (cleanup-data-connection client)))

(defun dump-file (client f)
  (if (eq (client-type client) :ascii-nonprint)
      (dump-file-ascii client f)
    (dump-file-binary client f))
  t)
  
(defun dump-file-ascii (client f)
  (let ((inbuffer (make-string 32768))
	(outbuffer (make-array 65536 :element-type '(unsigned-byte 8)))
	(sock (dataport-sock client))
	got)
    (while (not (= 0 (setf got (read-sequence inbuffer f :partial-fill t))))
	   (multiple-value-bind (ignore count)
	       (string-to-octets inbuffer 
				 :null-terminate nil 
				 :mb-vector outbuffer
				 :end got
				 :external-format *extfcrlf*)
	     (declare (ignore ignore))
	     (write-complete-vector outbuffer count sock))))
  t)

(defun dump-file-binary (client f)
  (let ((buffer (make-array 65536 :element-type '(unsigned-byte 8)))
	(sock (dataport-sock client))
	got)
    (while (/= 0 (setf got (read-vector buffer f)))
	   (write-complete-vector buffer got sock)))
  t)

(defun write-complete-vector (vec end stream)
  (let ((pos 0)
	newpos)
    (while (< pos end)
	   (setf newpos (write-vector vec stream :start pos :end end))
	   (if (= newpos pos)
	       (error "write-vector failed"))
	   (setf pos newpos)
	   (finish-output stream))))
      

(defun cmd-stor (client file)
  (store-common client file :supersede))

(defun cmd-appe (client file)
  (store-common client file :append))

(defun store-common (client file if-exists)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))
      
      (if (not (= 0 (client-restart client)))
	  (return (outline "452 REST > 0 not supported with STOR.")))
      
      (if (and (restricted client)
	       (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))
      
      (if (null (data-connection-prepared-p client))
	  (return (outline "452 No data connection has been prepared.")))
      
      (if (and (probe-file fullpath)
	       (file-directory-p fullpath))
	  (return (outline "550: ~a: is a directory." file)))
      
      (with-umask ((if (and (anonymous client) *quarantine-anonymous-uploads*)
		       #o777 
		     (client-umask client)))
	(ftp-with-open-file 
	 (f errno fullpath
	    :direction :output
	    :if-exists if-exists
	    :if-does-not-exist :create)
	 (if (null f)
	     (return (outline "550 ~A: ~A" file (strerror errno))))
	 
	 (if (null (establish-data-connection client))
	     (return))
	 
	 (outline "150 Opening ~A mode data connection for ~A."
		  (if (eq (client-type client) :ascii-nonprint)
		      "ASCII" "BINARY")
		  file)
	 
	 (if (handler-case (store-file client f)
	       (socket-error (c)
		 (if (or (eq (stream-error-identifier c) :read-timeout)
			 (eq (stream-error-identifier c) :write-timeout))
		     (outline "426 Data transfer timeout.")
		   (outline "426 Data connection: Broken pipe."))
		 nil)
	       (error (c)
		 (let ((*print-pretty* nil))
		   (outline "426 Error: ~A"
			    (substitute #\space #\newline
					(format nil "~A" c))))
		 nil))
	     (outline "226 Transfer complete."))

	 (xfer-log client fullpath :stor 
		   (excl::socket-bytes-read (dataport-sock client)))
	 
	 (cleanup-data-connection client))))))

(defun store-file (client out)
  (if (eq (client-type client) :ascii-nonprint)
      (store-file-ascii client out)
    (store-file-binary client out))
  (finish-output out)
  t)

(defun store-file-ascii (client out)
  (let ((inbuffer (make-array 32768 :element-type '(unsigned-byte 8)))
	(outbuffer (make-string 32768))
	(sock (dataport-sock client))
	(startpos 0)
	got)
    (while (> (setf got (read-vector inbuffer sock :start startpos)) startpos)
	   (multiple-value-bind (string outbytes usedbytes)
	       (octets-to-string inbuffer 
				 :string outbuffer 
				 :external-format *extfcrlf*
				 :end got
				 :truncate t)
	     (declare (ignore string))
	     (write-string outbuffer out :end outbytes)
	     (setf startpos (- got usedbytes))
	     ;; move remaining bytes to the beginning of the vector
	     ;; (This should only be 0 or 1 bytes)
	     (dotimes (i startpos)
	       (setf (aref inbuffer i) (aref inbuffer (+ i usedbytes))))))
    ;; flush any trailing data
    (if startpos
	(write-string (octets-to-string inbuffer 
					:string outbuffer
					:external-format *extfcrlf*
					:end startpos
					:truncate nil)
		      out :end startpos))))

(defun store-file-binary (client out)
  (let ((in (dataport-sock client))
	(buffer (make-array 65536 :element-type '(unsigned-byte 8)))
	got)
    (while (not (= 0 (setf got (read-vector buffer in))))
      (write-complete-vector buffer got out))))

(defun cmd-syst (client cmdtail)
  (declare (ignore cmdtail client))
  (outline "215 UNIX Type: L8"))

(defun cmd-cdup (client cmdtail)
  (declare (ignore cmdtail))
  (cmd-cwd client ".."))

(defun cmd-cwd (client cmdtail)
  (block nil
    (let ((newpwd (expand-tilde 
		   client 
		   (if (string= cmdtail "") "~" cmdtail))))

      (if (null newpwd)
	  (return (outline "550 Unknown user name after ~~")))
      
      (setf newpwd (make-full-path (pwd client) newpwd))

      (if (and (restricted client) 
	       (out-of-bounds-p client newpwd))
	  (return (outline "550 ~A: Permission denied." cmdtail)))
      
      (if (null (ftp-chdir newpwd))
	  (return (outline "550 ~A: Command failed." cmdtail)))
      
      (setf (pwd client) newpwd)
      
      (if *message-file*
	  (let ((msgfile (make-full-path newpwd *message-file*)))
	    (if (and (probe-file msgfile)
		     (not (gethash msgfile (message-seen client))))
		(progn
		  (setf (gethash msgfile (message-seen client)) t)
		  ;; dump-msg enforces the type and size limits.
		  (ignore-errors (dump-msg client "250" msgfile))))))
      
      (outline "250 ~S is the current directory." newpwd))))

;;; Returns nil if the user is unknown. 
(defun expand-tilde (client path)
  (block nil
    (if (not (match-regexp "^~" path))
	(return path))
    (let* ((slashpos (position #\/ path))
	   (name (subseq path 1 slashpos))
	   (dir (if (string= name "")
		    (pwent-dir (pwent client))
		  (let ((pwent (getpwnam name)))
		    (if (null pwent)
			(return nil)
		      (pwent-dir pwent))))))
      (if (null slashpos)
	  dir
	(concatenate 'string dir (subseq path slashpos))))))

(defun absolute-path-p (path)
  (and (not (string= path ""))
       (char= (schar path 0) #\/)))

(defun ensure-absolute-path (path)
  (if (not (absolute-path-p path))
      (error "path must be absolute!")))

(defun strip-trailing-slash (path)
  (if (string= path "/")
      "/"
    (replace-regexp path "^\\(.*\\)/$" "\\1")))

(defun ensure-trailing-slash (dir)
  (if* (char= (schar dir (1- (length dir))) #\/)
     then dir
     else (concatenate 'string dir "/")))
  

;; / ->  nil
;; /a -> (a)
;; /a/b -> (a b)
;; /a/b/ -> (a b)
;; Requires absolute path.
(defun path-to-list (path)
  (block nil
    (if (string= path "/")
	(return nil))
    (ensure-absolute-path path)
    (setf path (strip-trailing-slash path))
    (delimited-string-to-list (subseq path 1) #\/)))

;; handles . and .. and removes redundant slashes.
;; 'path' should be an absolute path
(defun canonicalize-path (path)
  (block nil
    (if (string= path "/")
	(return "/"))
    (setf path (path-to-list path))
    (let (res)
      (dolist (comp path)
	(cond
	 ((or (string= comp ".") (string= comp ""))
	  )
	 ((string= comp "..")
	  (pop res))
	 (t
	  (push comp res))))
      (setf res (reverse res))
      (if (null res)
	  (return "/"))
      (concatenate 'string "/" (list-to-delimited-string res #\/)))))


(defun make-full-path (pwd path)
  (block nil
    (if (absolute-path-p path)
	(return (canonicalize-path path)))
    (setf pwd (strip-trailing-slash pwd))
    (canonicalize-path
     (concatenate 'string
       pwd "/" path))))

;; Does somewhat less than make-full-path
(defun directory-plus-basename (directory basename)
  (concatenate 'string (ensure-trailing-slash directory) basename))

;; /home/dir/ is within /home/dir.
;; A trailing slash on 'parent' is stripped.
;; both 'dir' and 'parent' should be absolute names
;; DIR is within PARENT if it equals PARENT or continues it with "/".
;; A plain prefix test is wrong: it put /home/bobby within /home/bob,
;; letting a user restricted to /home/bob reach /home/bobby.
(defun within-dir-p (dir parent)
  (block nil
    (setf parent (strip-trailing-slash parent))
    (if (string= parent "/")
	(return t)) ;; everything is within the root directory
    (if (string= dir "/")
	(return nil)) ;; root dir isn't within anything else
    ;; strip trailing slash if there is one
    (setf dir (strip-trailing-slash dir))
    (let ((parentlen (length parent))
	  (dirlen (length dir)))
      (cond
       ((< dirlen parentlen) nil)
       ((= dirlen parentlen) (string= parent dir))
       (t (and (string= parent dir :end2 parentlen)
	       (char= (schar dir parentlen) #\/)))))))

;; Both paths are canonicalized first (canonicalize-path signals an
;; error on a relative path, which ends the session: fail closed), so
;; that "//", "." or ".." in either one can't defeat the comparison.
(defun out-of-bounds-p (client path)
  (not (within-dir-p (canonicalize-path path)
		     (canonicalize-path (pwent-dir (pwent client))))))

(defun mode-file-type (mode)
  (case (logand mode *s-ifmt*)
    (#.*s-ifsock* "s")
    (#.*s-iflnk*  "l")
    (#.*s-ifreg*  "-")
    (#.*s-ifdir*  "d")
    (#.*s-ifblk*  "b")
    (#.*s-ifchr*  "c")
    (#.*s-ififo*  "p") 
    (t            "?")))

(defun x-bit-string (is-set setuid-setgid sticky)
  (if* setuid-setgid
     then (if* is-set
	     then "s"
	     else "S")
   elseif sticky
     then (if* is-set
	     then "t"
	     else "T")
     else (if* is-set
	     then "x"
	     else "-")))

(defun permissions-to-string (mode which)
  (let ((perms (ash mode (ecase which
			   (:user -6)
			   (:group -3)
			   (:other 0))))
	(setuid (logtest *s-isuid* mode))
	(setgid (logtest *s-isgid* mode))
	(sticky (logtest *s-isvtx* mode)))
    (with-output-to-string (s)
      (write-char (if (logtest perms #b100) #\r #\-) s)
      (write-char (if (logtest perms #b010) #\w #\-) s)
      (write-string (x-bit-string (logtest perms #b001) 
				  (ecase which
				    (:user setuid)
				    (:group setgid)
				    (:other nil))
				  (and (eq which :other) sticky))
		    s))))

(defun mode-to-string (mode)
  (format nil "~a~a~a~a" 
	  (mode-file-type mode)
	  (permissions-to-string mode :user)
	  (permissions-to-string mode :group)
	  (permissions-to-string mode :other)))

#|
From gnu 'ls docs:

By default, file timestamps are listed in abbreviated form.  Most
locales use a timestamp like `2002-03-30 23:45'.  However, the default
POSIX locale uses a date like `Mar 30  2002' for non-recent timestamps,
and a date-without-year and time like `Mar 30 23:45' for recent
timestamps.

   A timestamp is considered to be "recent" if it is less than six
months old, and is not dated in the future.  If a timestamp dated today
is not listed in recent form, the timestamp is in the future, which
means you probably have clock skew problems which may break programs
like `make' that rely on file timestamps.
|#

;; approximately 6 months
(defparameter *recent* (* 30 6 86400))

;; FIXME: Consider always using UTC timezone
(defun mtime-to-string (mtime now)
  "MTIME and NOW are universal times"
  (let* ((delta (- now mtime)))
    (if* (and (>= delta 0)
	      (< delta *recent*))
       then ;; Recent.  Use MMM DD HH:MM format
	    (locale-format-time nil mtime nil nil nil "%b %e %H:%M")
       else ;; Non-recent. Use MMM DD  YYYY format
	    (locale-format-time nil mtime nil nil nil "%b %e  %Y"))))

(defun construct-long-directory-entry (path basename &optional (now (get-universal-time)))
  (let* ((sb (stat path))
	 (mode (stat-mode sb))
	 (nlinks (stat-nlink sb))
	 (uid (stat-uid sb))
	 (gid (stat-gid sb))
	 (size (stat-size sb))
	 (mtime (stat-mtime sb)))
    (format nil "~a ~4d ~9a~9a ~7d ~a ~a"
	    (mode-to-string mode)
	    nlinks
	    uid
	    gid
	    size
	    (mtime-to-string mtime now)
	    basename)))

(defun sorted-directory (dir)
  (if* (and (probe-file dir)
	    (not (file-directory-p dir)))
     then ;; Handle case where the client supplied the name of an existing file,
	  ;; in which case we just list that file
	  (list dir)
     else ;; Normal case
	  (setf dir
	    (if* (has-wildcard-p dir)
	       then dir
	       else (pathname-as-directory dir)))
	  (sort (directory dir)
		#'(lambda (p1 p2)
		    (string< (namestring p1) (namestring p2))))))

;; Guarded: (pathname-name p) can be nil or "" for some pathnames (e.g.
;; directory pathnames), and schar on that would signal an error.  ACL
;; 11's directory returns subdirectories with a name, so this wasn't
;; seen in practice; the guard is defensive.
(defun hidden-file-p (pathname)
  (let ((name (pathname-name pathname)))
    (and (stringp name)
	 (plusp (length name))
	 (char= #\. (schar name 0)))))

(defun construct-directory-listing (dir prefix &key all long)
  "DIR should be the output of make-full-path.  It may contain
   wildcards. Caller is responsible for checking bounds. 
   PREFIX is the actual directory name that the client supplied."

  (when (has-wildcard-p prefix)
    (setf prefix (dirname prefix)))
  
  (if* (or (string= prefix "") 
	   (string= prefix ".")
	   (string= prefix "./")) ;; (dirname "") returns this
     then (setf prefix nil))
  
  (let ((now (if long (get-universal-time)))
	res)
    (dolist (p (sorted-directory dir))
      (when (or all (not (hidden-file-p p)))
	(let ((basename (basename p)))
	  (if* long
	     then (push (construct-long-directory-entry p basename now) res)
	     else (if* (null prefix)
		     then (push basename res)
		     else (push (directory-plus-basename prefix basename) res))))))

    (nreverse res)))
    

(defun list-common (client path long all)
  (block nil
    (let ((fullpath (make-full-path (pwd client) path)))
      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." path)))
	
      (let ((listing (construct-directory-listing fullpath path :all all :long long)))

	(if (null (data-connection-prepared-p client))
	    (return (outline "452 No data connection has been prepared.")))
	  
	(if (null (establish-data-connection client))
	    (return))
	  
	(outline "150 Opening ASCII mode data connection for file list.")
	
	(let ((*outlinestream* (dataport-sock client)))
	  (dolist (path listing)
	    (outline "~A" path)))
	  
	(cleanup-data-connection client)
	(outline "226 Transfer complete.")))))

(defun cmd-nlst (client cmdline)
  (multiple-value-bind (path long all) 
      (parse-list-args cmdline)
    (list-common client path long all)))

(defun cmd-list (client cmdline)
  "LIST is basically the same as NLST but with implicit -l"
  (multiple-value-bind (path long all) 
      (parse-list-args cmdline)
    (declare (ignore long))
    (list-common client path t all)))


;; XXX -- according to the spec, this is supposed to work asynchronously.
;; XXX -- I'll probably never work on that.
(defun cmd-stat (client cmdtail)
  (block nil
    (if (not (string= cmdtail ""))
	(return (cmd-stat-file client cmdtail)))
    
    (outline "211-FTP server status:")
    (outline " Connected to ~A" 
	     (socket:ipaddr-to-dotted 
	      (socket:remote-host (client-sock client))))
    (outline " Logged in as ~A" (user client))
    (if (not (data-connection-prepared-p client))
	(outline " No data connection")
      (if (pasv client)
	  (outline " in Passive mode (~A:~A)"
		   (socket:ipaddr-to-dotted 
		    (socket:local-host (client-sock client)))
		   (socket:local-port (pasv client)))
	(outline " PORT (~A:~A)"
		 (socket:ipaddr-to-dotted (dataport-addr client))
		 (dataport-port client))))
    (outline "211 End of status")))

;; XXX - Doesn't do globbing.
(defun cmd-stat-file (client file)
  (block nil
    (if (and (restricted client)
	     (out-of-bounds-p client (make-full-path (pwd client) file)))
	(return (outline "550 ~A: Permission denied." file)))
    
    (outline "213-status of ~A:" file)
    ;; Pass the canonical, bounds-checked path rather than the raw
    ;; client string.  It is absolute, so it can't be taken as an
    ;; option (previously "STAT -R /" etc. reached ls as options), and
    ;; "--" ends ls's options as well.
    (with-external-command (stream
			    (concatenate 'vector
			      #.(vector "/bin/ls" "/bin/ls" "-la" "--")
			      (vector (make-full-path (pwd client) file))))
      (let (line)
	(while (setf line (read-line stream nil nil))
	       (outline "~A" line))))
    (outline "213 End of Status")))
  

(defun cmd-dele (client file)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))

      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))

      (if (and (anonymous client) *anonymous-delete-disabled*)
	  (return (outline "553 Delete permission denied." file)))
      
      (handler-case (delete-file fullpath)
	(file-error (c)
	  (return (outline "550 ~A: ~A." 
			   file (strerror (excl::syscall-error-errno c))))))
      
      (outline "250 DELE command successful."))))

(defun cmd-rmd (client file)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))

      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))
      
      (if (and (anonymous client) *anonymous-rmdir-disabled*)
	  (return (outline "553 RMD Permission denied.")))
      
      (handler-case (delete-directory fullpath)
	(file-error (c)
	  (return (outline "550 ~A: ~A."
			   file (strerror (excl::syscall-error-errno c))))))
      
      (outline "250 RMD command successful."))))
  
(defun cmd-mkd (client newdir)
  (block nil
    (let ((fullpath (make-full-path (pwd client) newdir)))
      
      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." newdir)))
      
      (if (and (anonymous client) *anonymous-mkdir-disabled*)
	  (return (outline "553 MKD Permission denied.")))
      
      (handler-case
	  (with-umask ((client-umask client))
	    (make-directory fullpath *default-directory-mode*))
	(file-error (c)
	  (return 
	    (outline "550 ~A: ~A." newdir 
		     (strerror (excl::syscall-error-errno c))))))
      
      (outline "257 ~S new directory created." fullpath))))
	       

;;; XXX --- doesn't have help for individual commands.
(defun cmd-help (client cmdtail)
  (block nil
    (if (string= cmdtail "")
	(return (help-main)))
    (let* ((spacepos (position #\space cmdtail))
	   (helpon (if spacepos 
		       (subseq cmdtail 0 spacepos)
		     cmdtail)))
      (if (equalp helpon "SITE")
	  (return (help-site client cmdtail)))
      (outline "550 Individual command HELP not implemented."))))

(defun help-main ()
  (outline "214-The following commands are recognized (* =>'s unimplemented).")
  (let ((i 0))
    (maphash 
     #'(lambda (key value)
	 (format *outlinestream* "   ~A~A~A"
		 (string-upcase key)
		 (if (not (cmd-implemented value)) "*" " ")
		 (if (= (length key) 3) " " ""))
	 (incf i)
	 (if (= i 8)
	     (progn
	       (outline "")
	       (setf i 0))))
     *cmds*)
    (if (not (= 0 i))
	(outline ""))
    (outline "214 Enjoy.")))

(defun cmd-mdtm (client file)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))
      
      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))
      
      (let ((mtime 
	     (handler-case (file-write-date fullpath)
	       (file-error (c)
		 (return
		   (outline "550 ~A: ~A."
			    file
			    (strerror (excl::syscall-error-errno c))))))))
	
	;; XXX -- Should be able to remove this soon
	(if (null mtime)
	    (return (outline "500 ~A: Operation failed" file)))
	
	(outline "213 ~A" (make-mdtm-string mtime))))))
	       

;; YYYYMMDDhhmmss   (in GMT)
(defun make-mdtm-string (utime)
  (multiple-value-bind (sec min hour day month year)
      (decode-universal-time utime 0)
    (format nil "~4,'0d~2,'0d~2,'0d~2,'0d~2,'0d~2,'0d"
	    year month day hour min sec)))

(defun parse-list-args (cmdline)
  "Returns values:
    1) path 
    2) long flag
    3) all flag
   "
  (let ((len (length cmdline)))
    (if* (and (plusp len)
	      (char= (schar cmdline 0) #\-))
       then ;; Apparent options.
	    (let ((pos 1)
		  long
		  all)
	      (while (< pos len)
		(case (schar cmdline pos)
		  (#\a
		   (setf all t))
		  (#\l
		   (setf long t))
		  (#\space
		   ;; Space encountered.  End of options.
		   (return))
		  (t
		   ;; Quietly ignore unknown options
		   ))
		;; end ecase
		(incf pos))
	      ;; end while

	      ;; With no path after the options ("LIST -la"), pos = len and
	      ;; (1+ pos) is past the end.  Standard CL makes that subseq an
	      ;; error; ACL 11 returns "", so keep the start in bounds
	      ;; rather than rely on that.
	      (values (subseq cmdline (min (1+ pos) len)) ;; path
		      long
		      all))
       else ;; No apparent options.  
	    cmdline)))

(defun has-wildcard-p (string)
  (or (position #\* string)
      (position #\? string)
      (position #\[ string)))

(defun cmd-size (client file)
  (block nil
    (let ((fullpath (make-full-path (pwd client) file)))
      
      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." file)))
      
      (let ((size (handler-case (file-length fullpath)
		    (file-error (c)
		      (return
			(outline "550 ~A: ~A."
				 file 
				 (strerror (excl::syscall-error-errno c))))))))

	(outline "213 ~D" size)))))

(defun cmd-rnfr (client from)
  (block nil
    (let ((fullpath (make-full-path (pwd client) from)))
      
      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." from)))
      
      (if (not (probe-file fullpath))
	  (return (outline "550 ~A: No such file or directory." from)))
      
      ;; Remember the canonical path that was bounds-checked, not the
      ;; raw string.  The raw string was later handed to rename, which
      ;; resolves it differently (ACL expands "~user/", the kernel
      ;; resolves ".." physically), and relative to whatever the
      ;; current directory is by the time RNTO arrives.
      (setf (rename-from client) fullpath)
      (outline "350 File exists, ready for destination name"))))

;; Does the actual work.
(defun cmd-rnto (client to)
  (block nil
    (let ((fullpath (make-full-path (pwd client) to))
	  (from (rename-from client)))

      (if (null from)
	  (return (outline "503 Bad sequence of commands.")))

      ;; RNFR state is single-use, including when RNTO is refused.
      (setf (rename-from client) nil)

      (if (and (anonymous client) *anonymous-rename-disabled*)
	  (return (outline "553 Rename permission denied.")))

      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." to)))

      ;; Use the canonical, bounds-checked paths (see cmd-rnfr).
      (handler-case
	  (when (rename from fullpath)
	    (outline "250 RNTO command successful."))
	;; XXX -- rename generates syscall-errors, not file-errors.
	(syscall-error (c)
	  (outline "550 rename: ~A."
		   (strerror (excl::syscall-error-errno c))))
	(error (c)
	  (ftp-log-client client "rename ~s to ~s failed: ~a~%" from fullpath c)
	  (outline "550 rename failed."))))))

(defun cmd-site (client cmdtail)
  (block nil
    (let* ((spacepos (position #\space cmdtail))
	   (sitecmd (if spacepos (subseq cmdtail 0 spacepos) cmdtail))
	   (handler (cdr (assoc sitecmd *sitecmds* :test #'equalp))))
      (if (null handler)
	  (return (outline "550 'SITE ~A': command not understood." cmdtail)))
      (funcall handler client
	       (if spacepos
		   (subseq cmdtail (1+ spacepos))
		 "")))))

(defun site-chmod (client cmdtail)
  (block nil
    (let* ((spacepos (position #\space cmdtail))
	   (mode (if spacepos (subseq cmdtail 0 spacepos)))
	   (file (if spacepos (subseq cmdtail (1+ spacepos))))
	   fullpath)
      (if (null spacepos)
	  (return
	    (outline "500 'SITE CHMOD ~A': Command not understood."
		     cmdtail)))
      ;; Only now is FILE known to be a string.
      (setf fullpath (make-full-path (pwd client) file))

      (if (and (restricted client) (out-of-bounds-p client fullpath))
	  (return (outline "550 ~A: Permission denied." cmdtail)))
      
      (if (and (anonymous client) *anonymous-chmod-disabled*)
	  (return (outline "553 Chmod permission denied.")))
      
      (setf mode (ignore-errors (parse-integer mode :radix 8)))
      
      (if (or (null mode) (< mode 0) (> mode #o777))
	  (return
	    (outline "501 CHMOD: Mode value must be between 0 and 0777")))
      
      ;; chmod the bounds-checked canonical path, not the raw string
      ;; (see cmd-rnfr for why they can differ).
      (handler-case (chmod fullpath mode)
	(file-error (c)
	  (return (outline "550 ~A: ~A." 
			   file (strerror (excl::syscall-error-errno c))))))
      
      (outline "200 CHMOD command successful."))))

(defun site-umask (client umask)
  (block nil
    (let ((newumask (ignore-errors (parse-integer umask :radix 8))))
      (if (null newumask)
	  (return 
	    (outline "500 'SITE UMASK ~A': command not understood." umask)))
      (if (or (< newumask 0) (> newumask #o777))
	  (return 
	    (outline "501 Bad UMASK value")))
      (outline "200 UMASK set to 0~o (was 0~o)" newumask (client-umask client))
      (umask newumask)
      (setf (client-umask client) newumask))))

(defun site-utime (client cmdtail)
  (block nil
    (multiple-value-bind (matched whole filename atime mtime ctime tz)
	(match-regexp
	 "^\\(.*\\) \\([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]\\) \\([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]\\) \\([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]\\) \\(.*\\)$"
	 cmdtail)
      (declare (ignore whole))
      
      (if (not matched)
	  (return (outline "501 Invalid arguments to SITE UTIME.")))
      (if (string/= tz "UTC")
	  (return (outline "501 Only UTC timezone is supported.")))
      
      (setf atime (timestring-to-ut atime))
      (setf mtime (timestring-to-ut mtime))
      (setf ctime (timestring-to-ut ctime))
      
      (let ((fullpath (make-full-path (pwd client) filename)))
	(if (and (restricted client) (out-of-bounds-p client fullpath))
	    (return (outline "550 ~A: Permission denied." filename)))
	
	(handler-case (utime fullpath atime mtime)
	  (file-error (c)
	    (outline "550 ~A: ~A" filename (strerror 
					    (excl::syscall-error-errno c))))
	  (error (c)
	    (ftp-log-client client "site umask ~A failed: ~A~%" fullpath c)
	    (outline "550 ~A: Unknown error" filename))
	  (:no-error (c)
	    (declare (ignore c))
	    (outline "200 SITE UTIME command successful.")))))))
	

;; YYYYMMDDHHMMSS
;; 01234567890123
(defun timestring-to-ut (string)
  (apply #'encode-universal-time
	 (mapcar #'parse-integer (list (subseq string 12 14)
				       (subseq string 10 12)
				       (subseq string 8 10)
				       (subseq string 6 8)
				       (subseq string 4 6)
				       (subseq string 0 4)
				       "0")))) ;; time zone
	 
  

;; doesn't use cmdtail
(defun help-site (client cmdtail)
  (declare (ignore client cmdtail))
  (outline "214-The following SITE commands are recognized.")
  (dolist (ent *sitecmds*)
    (format *outlinestream* "   ~A" (string-upcase (car ent))))
  (outline "")
  (outline "214 Enjoy."))

;;;;;;;;;

(defvar *usage*
  (format nil "~
Usage: aftpd [-f config_file_path] [-p port] [-d]
  Use -f to specify an alternate config file (default ~A).
  Use -p to specify an alternate FTP port.
  Use -d to start aftpd in debug mode.
Note: -p and -f override any setting in the config file.~%~%"
	  *configfile*))

(defun usage ()
  (format *error-output* "~a" *usage*)
  (exit -1 :quiet t))

(defun main (&rest args)
  (system:with-command-line-arguments
      ("df:p:t" debug-mode configfile ftpport test-mode)
      (rest :usage *usage*)
    (declare (ignore image))
    
    (when ftpport
      (let ((port (ignore-errors (parse-integer ftpport))))
	(when (or (null port) 
		  (< port 1)
		  (> port 65535))
	  (error "Invalid port number: ~a" ftpport))
	;; Acceptable
	(setf ftpport port)))
    
    (when configfile
      (when (not (probe-file configfile))
	(error "Config file ~a does not exist." configfile))
      (setq *configfile* configfile))

    (load-config-file)
    
    (when debug-mode (setq *debug* t))
    (when test-mode
      (warn "~
It is VERY DANGEROUS to run in test mode.  ~
Never run a server in test mode on a machine open to people you do not ~
trust 100%!  It gives them unfettered access to your files!")
      (setq *debug* t *test* t))
    (when ftpport (setq *ftpport* ftpport))
    (when rest (usage))

    ;;(setf socket:*print-hostname-in-stream* nil)
    
    (open-logs)

    (when (not *debug*)
      (with-fork pid
	;; parent form
	(return-from main 0)
	;; child form
	(progn
	  (ftp-chdir "/")
	  (detach-from-terminal :output-stream *logstream*
				:error-output-stream *logstream*))))

    (install-signal-handlers)
    (ftp-log "Allegro FTPd v~A started.~%" *ftpd-version*)
    (main-loop)))

;; Without handlers, Allegro CL exits with status 1 on SIGTERM and
;; SIGHUP.  systemd stops the service with SIGTERM (to the server and
;; every session), so each stop was logged as a failure, and
;; "systemctl reload" (SIGHUP) made the server exit, to be started
;; again only because of Restart=always.
;;
;; SIGTERM: log it and exit 0.  SIGHUP: log it and keep running; there
;; is nothing to reload, because each new session rereads the config
;; file and reopens the logs (see ftpd-main).  Changes to *ftpport* or
;; *interface* need a restart.  Sessions are forked from the server,
;; so they inherit these handlers.
(defun install-signal-handlers ()
  (add-signal-handler
   excl::*sigterm*
   #'(lambda (&rest args)
       (declare (ignore args))
       (ignore-errors (ftp-log "Terminating on SIGTERM.~%"))
       (exit 0 :no-unwind t :quiet t)))
  (add-signal-handler
   excl::*sighup*
   #'(lambda (&rest args)
       (declare (ignore args))
       (ignore-errors
	(ftp-log "SIGHUP ignored: new sessions reread ~a; restart to ~
change the port or interface.~%"
		 *configfile*))
       t)))

(defun load-config-file ()
  (when (probe-file *configfile*)
    (load *configfile* :verbose nil))
  (dolist (addr *pasvipaddrs*)
    (when (not (network-address-p (car addr)))
      (setf (car addr) (parse-addr (car addr)))
      (setf (cdr addr) (socket:dotted-to-ipaddr (cdr addr))))))

;;;;;;;;;

(defun build ()
  (let (files)
    (dolist (file *extra-files*)
      (push (concatenate 'string file ".fasl") files))
    (setf files (cons "ftpd.fasl" (reverse files)))
    (setf files (append files '(:srecord :locale))) ;; add modules here
    (setq files (cons "config.cl" files))
    (compile-file-if-needed "ftpd.cl")
    (generate-executable "aftpd" files
			 :runtime :standard
			 )))


