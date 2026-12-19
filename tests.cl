;; This software is Copyright (c) Franz Inc., 2001-2026.
;; Franz Inc. grants you the rights to distribute
;; and use this software as governed by the terms
;; of the Lisp Lesser GNU Public License
;; (http://opensource.franz.com/preamble.html),
;; known as the LLGPL.

;;; Tests for the security-related behavior of aftpd.
;;;
;;; Load after load.cl, then call (run-tests) or (run-tests :privileged t):
;;;   make test-unit         ; no root needed
;;;   make test-privileged   ; must be root (e.g. in a disposable container)
;;;
;;; No accounts are created and no system files are changed.  The tests
;;; use only existing accounts: root (only to check that it is refused;
;;; its password is never needed) and nobody.  Everything else lives in
;;; a temporary directory that is removed at the end, and the pids file
;;; is redirected there too.
;;;
;;; Most tests run the real command handlers in this process, over a
;;; loopback TCP connection, with a hand-built client object.  Session
;;; tests run ftpd-main itself in a thread.  The privileged tests run in
;;; forked children, so that changing uid or chroot'ing doesn't affect
;;; the test process.
;;;
;;; Two tests include a "control": they run the attack directly (e.g.
;;; tar with the raw option argument) to show that it works without
;;; aftpd's protection, so a pass isn't just the attack failing anyway.

(in-package :user)

(defvar *passes* 0)
(defvar *skips* nil)
(defvar *failures* nil)
(defvar *tmp* nil)      ;; temporary directory, with trailing slash
(defvar *srv* nil)      ;; server side of the loopback control connection
(defvar *cli* nil)      ;; client side
(defvar *client* nil)   ;; the client object under test

(defmacro deftest-check (name form)
  `(report ,name (handler-case ,form
		   (error (c) (format nil "error: ~a" c)))))

(defun report (name result)
  ;; RESULT is t for a pass, a string starting "skipped" for a skip;
  ;; anything else (nil or another string) is a failure.
  (if* (eq result t)
     then (incf *passes*)
	  (format t "~&  ok    ~a~%" name)
   elseif (and (stringp result) (eql 0 (search "skipped" result)))
     then (push name *skips*)
	  (format t "~&  skip  ~a (~a)~%" name result)
     else (push name *failures*)
	  (format t "~&  FAIL  ~a~@[ (~a)~]~%" name result)))

(defun tmp (&rest parts)
  (apply #'concatenate 'string *tmp* parts))

(defun write-file (path contents)
  (with-open-file (f path :direction :output :if-exists :supersede)
    (write-string contents f)))

(defun contains (string substring)
  (and (stringp string) (search substring string) t))

;;; Loopback connections

(defun socket-pair ()
  "Returns (values server-side client-side) of a loopback TCP connection."
  (let ((serv (socket:make-socket :connect :passive :local-host "127.0.0.1"
				  :local-port 0)))
    (unwind-protect
	(let ((cli (socket:make-socket :remote-host "127.0.0.1"
				       :remote-port (socket:local-port serv))))
	  (values (socket:accept-connection serv) cli))
      (close serv))))

(defun read-reply (sock &key (timeout 10))
  "Read reply lines until a final reply (\"ddd \" not starting with 1).
   Returns all lines joined with newlines, or :timeout."
  (let (lines)
    (or (mp:with-timeout (timeout :timeout)
	  (loop
	    (let ((line (read-line sock nil nil)))
	      (when (null line)
		(return (format nil "~{~a~^~%~}" (reverse lines))))
	      (setf line (string-right-trim '(#\return) line))
	      (push line lines)
	      (when (and (>= (length line) 4)
			 (digit-char-p (schar line 0))
			 (char= (schar line 3) #\space)
			 (char/= (schar line 0) #\1))
		(return (format nil "~{~a~^~%~}" (reverse lines)))))))
	:timeout)))

(defun read-all (sock &key (timeout 10))
  "Read SOCK to EOF and return the characters as a string."
  (mp:with-timeout (timeout :timeout)
    (with-output-to-string (s)
      (let (c)
	(while (setf c (read-char sock nil nil))
	  (write-char c s))))))

(defun cmd (line)
  "Run LINE through dispatch-cmd for *client*.  Returns (values reply
   dispatch-result)."
  (let* ((*outlinestream* *srv*)
	 (result (dispatch-cmd *client* line)))
    (values (read-reply *cli*) result)))

(defun reply-code-p (reply code)
  (and (stringp reply)
       ;; the final line carries the code
       (let ((last (subseq reply (let ((nl (position #\newline reply
						  :from-end t)))
				   (if nl (1+ nl) 0)))))
	 (and (>= (length last) 3) (string= code last :end2 3)))))

(defun log-text ()
  (get-output-stream-string *logstream*))

(defun pasv-port (reply)
  "Port number from a 227 reply."
  (multiple-value-bind (ok whole p1 p2)
      (match-regexp "(.*,\\([0-9]+\\),\\([0-9]+\\))" reply)
    (declare (ignore whole))
    (and ok (+ (* 256 (parse-integer p1)) (parse-integer p2)))))

;;; Setup

(defun make-tree ()
  (setf *tmp* (format nil "/tmp/aftpd-tests-~d/" (getpid)))
  (dolist (d '("home/bob/sub/" "home/bobby/" "anon/"))
    (ensure-directories-exist (tmp d)))
  (write-file (tmp "home/bob/own.txt") "mine")
  (write-file (tmp "home/bobby/secret.txt") "TOPSECRET")
  (write-file (tmp "anon/marker") "inside the chroot")
  (chmod (tmp "home/bobby/secret.txt") #o600))

(defun remove-tree ()
  (when *tmp*
    (ignore-errors (excl.osi:command-output (format nil "rm -rf '~a'" *tmp*)))))

(defun nobody-pwent (dir)
  (let ((p (copy-structure (getpwnam "nobody"))))
    (setf (pwent-dir p) dir)
    p))

(defun new-restricted-client ()
  "A logged-in client for user 'bob', restricted to home/bob."
  (when *srv* (ignore-errors (close *srv*)) (ignore-errors (close *cli*)))
  (multiple-value-setq (*srv* *cli*) (socket-pair))
  (let ((c (make-instance 'client :sock *srv*))
	(home (tmp "home/bob")))
    (setf (user c) "bob"
	  (pwent c) (nobody-pwent home)
	  (logged-in c) t
	  (restricted c) t
	  (pwd c) home)
    (ftp-chdir home)
    (setf *client* c)))

(defun new-anonymous-client ()
  "A not-yet-logged-in client, for USER/PASS tests."
  (when *srv* (ignore-errors (close *srv*)) (ignore-errors (close *cli*)))
  (multiple-value-setq (*srv* *cli*) (socket-pair))
  (setf *client* (make-instance 'client :sock *srv*)))

(defun set-test-config ()
  ;; Fresh defaults, then make everything safe for in-process testing.
  (load "config.cl" :verbose nil)
  (setq *pidsfile* (tmp "ftp.pids")
	*configfile* (tmp "no-such-config.cl")
	*badpwdelay* 0
	*connecttimeout* 3
	*maxusers* nil
	*debug* nil
	*test* nil
	*logstream* (make-string-output-stream)))

;;; Unit tests of pure functions

(defun test-functions ()
  (format t "~&Pure functions:~%")
  (deftest-check "within-dir-p: /home/bobby is not within /home/bob"
    (not (within-dir-p "/home/bobby" "/home/bob")))
  (deftest-check "within-dir-p: /home/bob/x is within /home/bob"
    (within-dir-p "/home/bob/x" "/home/bob"))
  (deftest-check "within-dir-p: /home/bob is within /home/bob/"
    (within-dir-p "/home/bob" "/home/bob/"))
  (deftest-check "within-dir-p: /home is not within /home/bob"
    (not (within-dir-p "/home" "/home/bob")))
  (deftest-check "within-dir-p: everything is within /"
    (within-dir-p "/etc" "/"))
  (let ((c (make-instance 'client :sock nil)))
    (setf (pwent c) (nobody-pwent "/home//bob/"))
    (deftest-check "out-of-bounds-p canonicalizes the home directory"
      (and (not (out-of-bounds-p c "/home/bob/x"))
	   (out-of-bounds-p c "/home/bobby/x"))))
  (deftest-check "make-full-path resolves .. lexically"
    (string= (make-full-path "/home/bob" "../bobby/x") "/home/bobby/x"))

  (let ((hash (crypt "secret" "$6$abcdefgh$")))
    (deftest-check "password-matches-p accepts the right password"
      (password-matches-p "secret" hash))
    (deftest-check "password-matches-p rejects a wrong password"
      (not (password-matches-p "wrong" hash)))
    (deftest-check "password-matches-p rejects a locked (!) hash"
      (not (password-matches-p "secret" (concatenate 'string "!" hash))))
    (deftest-check "password-matches-p rejects *, x, empty and nil"
      (notany #'(lambda (h) (password-matches-p "secret" h))
	      '("*" "x" "" nil)))
    ;; crypt("x", "*0") style failure tokens must never match
    (deftest-check "password-matches-p rejects crypt's *0 failure token"
      (not (password-matches-p "anything" "*0"))))

  (deftest-check "safe-command-arg prefixes ./ to option-like names"
    (string= (safe-command-arg "--files-from=x") "./--files-from=x"))
  (deftest-check "safe-command-arg leaves ordinary names alone"
    (string= (safe-command-arg "dir") "dir"))

  (deftest-check "parse-list-args: \"-la\" with no path doesn't error"
    (equal (multiple-value-list (parse-list-args "-la")) '("" t t)))
  (deftest-check "parse-list-args: \"-l foo\""
    (equal (multiple-value-list (parse-list-args "-l foo")) '("foo" t nil))))

(defun test-get-request ()
  (format t "~&get-request:~%")
  (flet ((req (string)
	   (get-request (make-instance 'client
			  :sock (make-string-input-stream string)))))
    (deftest-check "normal line"
      (equal (req (format nil "USER bob~c~c" #\return #\newline)) "USER bob"))
    (deftest-check "bare LF inside a command is rejected"
      (eq (req (format nil "NOOP~cfake log line~c~c"
		       #\newline #\return #\newline))
	  :bad-characters))
    (deftest-check "NUL inside a command is rejected"
      (eq (req (format nil "RETR a~cb~c~c" (code-char 0) #\return #\newline))
	  :bad-characters))
    (deftest-check "DEL inside a command is rejected"
      (eq (req (format nil "RETR a~cb~c~c" (code-char 127) #\return #\newline))
	  :bad-characters))
    (deftest-check "overlong line"
      (eq (req (format nil "~a~c~c" (make-string 6000 :initial-element #\a)
		       #\return #\newline))
	  :line-too-long))
    (deftest-check "EOF"
      (eq (req "") :eof))))

;;; In-process command tests

(defun test-logging ()
  (format t "~&Password logging:~%")
  (new-anonymous-client)
  (log-text)
  (cmd "PASS hunter2")
  (cmd "   PASS hunter2")
  (let ((log (log-text)))
    (deftest-check "PASS (with or without leading spaces) is masked"
      (and (not (contains log "hunter2"))
	   (= 2 (count-matches log "PASS XXXXXX")))))
  (multiple-value-bind (reply) (cmd "   PASS hunter2")
    (deftest-check "\" PASS x\" is parsed as PASS"
      (reply-code-p reply "503"))))

(defun count-matches (string sub)
  (let ((n 0) (start 0) pos)
    (while (setf pos (search sub string :start2 start))
      (incf n)
      (setf start (1+ pos)))
    n))

(defun test-login ()
  ;; Each case runs in a forked child.  If a regression let the login
  ;; succeed, cmd-pass would change uid (and, for anonymous, chroot) --
  ;; in this process, wrecking the rest of the run.  (This happened when
  ;; these tests were run against the original code, whose anonymous
  ;; login carried on after anonymous-setup failed.)
  (format t "~&Login (forked children):~%")
  ;; Test mode skips the password check, so only *denied-users* can
  ;; refuse root here.
  (deftest-check "root is refused (*denied-users*)"
    (= 0 (in-child
	  #'(lambda ()
	      (setq *test* t)
	      (new-anonymous-client)
	      (cmd "USER root")
	      (and (reply-code-p (cmd "PASS anything") "530")
		   (not (logged-in *client*)))))))

  (deftest-check "anonymous is refused when its account is denied"
    (= 0 (in-child
	  #'(lambda ()
	      (new-anonymous-client)
	      (let ((*anonymous-ftp-account* "nobody")
		    (*denied-users* '("nobody")))
		(cmd "USER anonymous")
		(and (reply-code-p (cmd "PASS me@example.com") "530")
		     (not (logged-in *client*)))))))))

(defun test-port ()
  (format t "~&PORT/PASV:~%")
  (new-restricted-client)
  (deftest-check "PORT rejects a field above 255"
    (reply-code-p (cmd "PORT 127,0,0,1,1000,0") "501"))
  (deftest-check "PORT rejects another host"
    (reply-code-p (cmd "PORT 10,1,2,3,200,10") "500"))
  (deftest-check "PORT rejects a privileged port"
    (reply-code-p (cmd "PORT 127,0,0,1,0,21") "500"))

  ;; Active mode: the data connection must come from an unprivileged
  ;; port (privileges are dropped for good, so port 20 is unavailable).
  (let ((listener (socket:make-socket :connect :passive
				      :local-host "127.0.0.1" :local-port 0)))
    (unwind-protect
	(let ((port (socket:local-port listener)))
	  (cmd (format nil "PORT 127,0,0,1,~d,~d" (ash port -8)
		       (logand port 255)))
	  (let ((reply (cmd "NLST")))
	    (let ((data (socket:accept-connection listener)))
	      (unwind-protect
		  (let ((listing (read-all data)))
		    (deftest-check "active mode works from an unprivileged port"
		      (and (reply-code-p reply "226")
			   (contains listing "own.txt")
			   (/= 20 (socket:remote-port data)))))
		(close data)))))
      (close listener)))

  (let ((ports (loop repeat 5
		   collect (prog1 (pasv-port (cmd "PASV"))
			     (cleanup-data-connection *client*)))))
    (deftest-check "PASV ports come from the configured range"
      (every #'(lambda (p) (and p (<= (car *pasvrange*) p (cdr *pasvrange*))))
	     ports)))
  ;; A one-port range whose port is already in use: PASV must give up
  ;; after *pasv-max-tries* instead of looping forever.
  (let ((busy (socket:make-socket :connect :passive :local-host "127.0.0.1"
				  :local-port 0)))
    (unwind-protect
	(let ((*pasvrange* (cons (socket:local-port busy)
				 (socket:local-port busy))))
	  ;; The original code looped forever here; time out instead.
	  (deftest-check "PASV gives up when no port can be bound"
	    (mp:with-timeout (30 "timed out: PASV kept retrying")
	      (reply-code-p (cmd "PASV") "425"))))
      (close busy))))

(defun test-restricted ()
  ;; Each check starts from a fresh client in home/bob, so one failure
  ;; (e.g. a CWD that wrongly succeeds) can't cascade into the others.
  (format t "~&Restricted user (bob, confined to home/bob):~%")
  (new-restricted-client)
  (deftest-check "CWD ../bobby is refused"
    (reply-code-p (cmd "CWD ../bobby") "550"))
  (new-restricted-client)
  (deftest-check "CWD to bobby's absolute path is refused"
    (reply-code-p (cmd (format nil "CWD ~a" (tmp "home/bobby"))) "550"))
  (new-restricted-client)
  (deftest-check "CWD sub is allowed"
    (reply-code-p (cmd "CWD sub") "250"))
  (new-restricted-client)
  (deftest-check "SIZE of bobby's file is refused"
    (reply-code-p (cmd "SIZE ../bobby/secret.txt") "550"))
  (new-restricted-client)
  (deftest-check "SIZE of own file is allowed"
    (reply-code-p (cmd "SIZE own.txt") "213"))
  (new-restricted-client)
  (let ((before (stat-mode (stat (tmp "home/bobby/secret.txt")))))
    (deftest-check "SITE CHMOD of bobby's file is refused"
      (and (reply-code-p (cmd "SITE CHMOD 777 ../bobby/secret.txt") "550")
	   (= before (stat-mode (stat (tmp "home/bobby/secret.txt"))))))
    (chmod (tmp "home/bobby/secret.txt") #o600))
  (new-restricted-client)
  (cmd "RNFR own.txt")
  (deftest-check "RNTO into bobby's directory is refused"
    (and (reply-code-p (cmd "RNTO ../bobby/stolen.txt") "550")
	 (probe-file (tmp "home/bob/own.txt"))
	 (not (probe-file (tmp "home/bobby/stolen.txt")))))
  (restore-own-file)
  ;; RNFR remembers the checked full path, not the raw name, so a CWD
  ;; between RNFR and RNTO can't change which file is renamed.
  (new-restricted-client)
  (cmd "RNFR own.txt")
  (cmd "CWD sub")
  (deftest-check "RNFR/RNTO use the checked full paths"
    (and (reply-code-p (cmd "RNTO moved.txt") "250")
	 (probe-file (tmp "home/bob/sub/moved.txt"))
	 (not (probe-file (tmp "home/bob/own.txt")))))
  (restore-own-file)
  (new-restricted-client)
  (deftest-check "STAT --help is not passed to ls as an option"
    (let ((reply (cmd "STAT --help")))
      (and (contains reply "213") (not (contains reply "Usage"))))))

(defun restore-own-file ()
  "Put home/bob/own.txt back and remove files a failed check left."
  (dolist (f '("home/bob/sub/moved.txt" "home/bobby/stolen.txt"))
    (ignore-errors (delete-file (tmp f))))
  (write-file (tmp "home/bob/own.txt") "mine"))

(defun tar-output (args dir)
  "Run /bin/tar with ARGS in DIR; return its stdout as a string."
  (let ((old (current-directory)))
    (unwind-protect
	(progn
	  (chdir dir)
	  (multiple-value-bind (out err pid)
	      (run-shell-command (concatenate 'vector #("/bin/tar" "/bin/tar")
					      args)
				 :output :stream :error-output :stream
				 :input "/dev/null" :wait nil)
	    (unwind-protect (read-all out)
	      (close out) (close err)
	      (sys:reap-os-subprocess :pid pid))))
      (chdir old))))

(defun test-conversions ()
  (format t "~&Conversions (option injection):~%")
  (new-restricted-client)
  ;; A file list naming bobby's file, which bob can't otherwise reach.
  (write-file (tmp "home/bob/list") (format nil "~a~%"
					    (tmp "home/bobby/secret.txt")))
  (if* (not (probe-file "/bin/tar"))
     then (report "conversion option injection" "skipped: no /bin/tar")
     else ;; Control: tar run with the raw name, as before the fix, does
	  ;; archive bobby's file.
	  (deftest-check "control: raw --files-from argument reads bobby's file"
	    (contains (tar-output #("cf" "-" "--files-from=list")
				  (tmp "home/bob/"))
		      "TOPSECRET"))
	  (cmd "TYPE I")
	  (let* ((port (pasv-port (cmd "PASV")))
		 (data (socket:make-socket :remote-host "127.0.0.1"
					   :remote-port port)))
	    (unwind-protect
		(let* ((reply (cmd "RETR --files-from=list.tar"))
		       (archive (read-all data)))
		  (deftest-check "RETR --files-from=list.tar doesn't leak the file"
		    (and (stringp reply)
			 (not (contains archive "TOPSECRET")))))
	      (close data)))))

(defun test-message-files ()
  (format t "~&Message files:~%")
  (new-restricted-client)
  (write-file (tmp "home/bob/big.msg")
	      (make-string 200000 :initial-element #\a))
  (let ((*outlinestream* *srv*))
    (dump-msg *client* "250" (tmp "home/bob/big.msg"))
    (outline "250 done"))
  (let ((reply (read-reply *cli*)))
    (deftest-check "a huge single-line message is cut at *max-message-bytes*"
      (< (length reply) (+ *max-message-bytes* 100))))
  (ignore-errors (delete-file (tmp "home/bob/zero.msg")))
  (symlink "/dev/zero" (tmp "home/bob/zero.msg"))
  (let ((*outlinestream* *srv*))
    (deftest-check "a symlink to /dev/zero is not read"
      (mp:with-timeout (10 nil)
	(dump-msg *client* "250" (tmp "home/bob/zero.msg"))
	t))
    (outline "250 done"))
  (read-reply *cli*))

(defun test-pids ()
  (format t "~&Connection counting:~%")
  (multiple-value-bind (out err pid)
      (run-shell-command "exit 0" :wait nil :output :stream
			 :error-output :stream)
    (close out) (close err)
    (sleep 1) ;; let it exit; it stays a zombie until reaped
    (deftest-check "zombie-process-p sees an exited, unreaped child"
      (zombie-process-p pid))
    (deftest-check "zombie-process-p: this process is not a zombie"
      (not (zombie-process-p (getpid))))
    (write-file *pidsfile* (format nil "(~d ~d)~%" pid (getpid)))
    (deftest-check "probe-pids-file doesn't count zombies"
      (= 1 (probe-pids-file)))
    (sys:reap-os-subprocess :pid pid))
  (write-file *pidsfile* "(#.(error \"read-eval\"))")
  (deftest-check "the pids file is read with *read-eval* nil"
    (handler-case (progn (probe-pids-file) "read succeeded?")
      (reader-error () t)
      (error (c) (if (contains (format nil "~a" c) "read-eval")
		     "#. was evaluated"
		   t))))
  (ignore-errors (delete-file *pidsfile*)))

(defun spawn-session (pids maxusers lines &key during)
  "Start a real session with spawn-client (forked, as the server does),
   with the pids file holding PIDS and *maxusers* MAXUSERS.  Sends
   LINES as run-session does and returns the replies.  DURING, if
   given, is called after the first reply and its value is returned as
   a second value."
  (write-file *pidsfile* (format nil "~s~%" pids))
  (let ((serv (socket:make-socket :connect :passive :local-host "127.0.0.1"
				  :local-port 0))
	cli replies during-result)
    (unwind-protect
	(progn
	  (setf cli (socket:make-socket :remote-host "127.0.0.1"
					:remote-port (socket:local-port serv)))
	  ;; The forked session inherits these bindings.  *debug* keeps
	  ;; open-logs from opening the real log files.
	  (let ((*maxusers* maxusers)
		(*debug* t)
		(*standard-output* (make-broadcast-stream)))
	    (spawn-client (socket:accept-connection serv) serv))
	  ;; If the session closes the connection (e.g. it was refused),
	  ;; writing to it can close CLI, and then reading signals an
	  ;; error; record that as :closed.
	  (push (or (ignore-errors (read-reply cli)) :closed) replies)
	  (when during (setf during-result (funcall during)))
	  (dolist (line lines)
	    (ignore-errors
	     (format cli "~a~c~c" line #\return #\newline)
	     (force-output cli))
	    (push (or (ignore-errors (read-reply cli :timeout 5)) :closed)
		  replies)))
      (ignore-errors (close serv))
      (when cli (ignore-errors (close cli))))
    (values (reverse replies) during-result)))

(defun pids-in-file ()
  (with-open-file (f *pidsfile*)
    (let ((*read-eval* nil)) (read f nil nil))))

(defun test-connection-limit ()
  ;; The session process adds its own pid to the pids file (spawn-client
  ;; calls add-pid) before ftpd-main checks the limit, so the count
  ;; includes the new session.  This process, which is alive, stands in
  ;; for another session in the pids file.
  (format t "~&Connection limit (spawn-client):~%")
  (multiple-value-bind (replies pids)
      (spawn-session '() 1 '("QUIT") :during #'pids-in-file)
    (deftest-check "first session under *maxusers* 1 is accepted"
      (reply-code-p (first replies) "220"))
    (deftest-check "the session registers its pid at connect time"
      (and (= 1 (length pids)) (/= (first pids) (getpid))))
    (deftest-check "QUIT works in the accepted session"
      (reply-code-p (second replies) "221")))
  (let ((replies (spawn-session (list (getpid)) 1 '())))
    (deftest-check "second session under *maxusers* 1 is refused at connect"
      (and (reply-code-p (first replies) "421")
	   (contains (first replies) "Connection limit exceeded"))))
  ;; The PASS-time check counts the same way, so a session admitted at
  ;; connect time isn't then refused at PASS.  nobody's password is
  ;; locked, so the login fails as a bad password instead.
  (let ((replies (spawn-session '() 1 '("USER nobody" "PASS wrongpw"))))
    (deftest-check "PASS doesn't refuse a session admitted at connect"
      (and (reply-code-p (third replies) "530")
	   (not (contains (third replies) "Connection limit")))))
  (ignore-errors (delete-file *pidsfile*)))

;;; Sessions through ftpd-main

(defun run-session (lines &key settings)
  "Run ftpd-main in a thread on a fresh connection, send LINES (each
   followed by CRLF, after reading the previous reply), and return
   (values replies log).  SETTINGS is an alist of variables to bind in
   the session thread (bindings made here wouldn't be visible there)."
  (multiple-value-bind (srv cli) (socket-pair)
    (let* ((log (make-string-output-stream))
	   (saved-log *logstream*)
	   (proc (mp:process-run-function "session"
		   #'(lambda ()
		       (progv (list* '*standard-output* '*debug*
				     (mapcar #'car settings))
			   (list* log t (mapcar #'cdr settings))
			 (ftpd-main srv)))))
	   (replies (list (read-reply cli))))
      (dolist (line lines)
	(ignore-errors
	 (format cli "~a~c~c" line #\return #\newline)
	 (force-output cli))
	(push (read-reply cli :timeout 5) replies))
      (loop repeat 100 while (mp:process-active-p proc) do (sleep 0.1))
      (ignore-errors (close cli))
      (ignore-errors (close srv))
      ;; ftpd-main's open-logs set the global *logstream*; restore it.
      (setq *logstream* saved-log)
      (values (reverse replies) (get-output-stream-string log)))))

(defun test-sessions ()
  (format t "~&Whole sessions (ftpd-main):~%")
  (multiple-value-bind (replies)
      (run-session (list (format nil "NOOP~cX" #\newline) "QUIT"))
    (deftest-check "a command with a bare LF is refused"
      (contains (second replies) "Invalid characters")))

  ;; An error during PASS must not log a backtrace: cmd-pass's frame
  ;; holds the cleartext password.  A bad *badpwdelay* makes cmd-pass
  ;; fail after the password check.
  (multiple-value-bind (replies log)
      (run-session '("USER nobody" "PASS secretpw42")
		   :settings '((*badpwdelay* . :not-a-number)))
    (declare (ignore replies))
    (deftest-check "an error during PASS logs no backtrace or password"
      (and (contains log "backtrace suppressed")
	   (not (contains log "secretpw42"))
	   (not (contains log "Backtrace:")))))

  ;; Control: an error in another command does log a backtrace.  Test
  ;; mode is used only to log in without a password.
  (multiple-value-bind (replies log)
      (run-session '("USER nobody" "PASS x" "PASV")
		   :settings '((*pasvrange* . :not-a-range) (*test* . t)))
    (declare (ignore replies))
    (deftest-check "control: an error in another command logs a backtrace"
      (contains log "Backtrace:"))))

;;; Privileged tests (root only), each in a forked child

(defun in-child (thunk)
  "Run THUNK in a forked child; returns the child's exit status.  THUNK
   returns t for success; anything else (or an error) is failure."
  (let ((pid (fork)))
    (if* (= pid 0)
       then (exit (handler-case (if (eq (funcall thunk) t) 0 1)
		    (error (c)
		      (ignore-errors (format t "~&    child error: ~a~%" c))
		      2))
		  :no-unwind t :quiet t)
       else (values (waitpid pid)))))

(defun test-privileged ()
  (format t "~&Privileged (forked children):~%")
  (let ((nobody (getpwnam "nobody")))
    (deftest-check "drop-privileges is permanent"
      (= 0 (in-child
	    #'(lambda ()
		(drop-privileges "nobody" nobody)
		(and (= (getuid) (pwent-uid nobody))
		     (= (geteuid) (pwent-uid nobody))
		     (= (getgid) (pwent-gid nobody))
		     (null (ignore-errors (seteuid 0) t)))))))

    (deftest-check "*retain-root-for-port-20* keeps root (the old behavior)"
      (= 0 (in-child
	    #'(lambda ()
		(let ((*retain-root-for-port-20* t))
		  (drop-privileges "nobody" nobody))
		(and (= (geteuid) (pwent-uid nobody))
		     (= (getuid) 0)
		     (ignore-errors (seteuid 0) t))))))

    (deftest-check "anonymous chroot works and can't be escaped after login"
      (= 0 (in-child
	    #'(lambda ()
		(multiple-value-bind (srv cli) (socket-pair)
		  (declare (ignore cli))
		  (let ((c (make-instance 'client :sock srv))
			(*outlinestream* srv))
		    (setf (pwent c) (nobody-pwent (tmp "anon"))
			  (anonymous c) t)
		    (and (anonymous-setup c)
			 (probe-file "/marker")
			 (not (probe-file "/etc/passwd"))
			 (progn (drop-privileges "nobody" (pwent c)) t)
			 ;; chroot needs root; it must fail now
			 (null (ignore-errors (chroot "/") t))
			 (null (ignore-errors (seteuid 0) t))))))))))

  ;; The original code ignored anonymous-setup's failure and logged the
  ;; user in, unchrooted.  To see that, the server must be root (as in
  ;; production) and only chroot must fail, so the child replaces chroot
  ;; with a failing version.  (As non-root, the original code's next
  ;; step, initgroups, also fails and disconnects, hiding the bug.)
  (deftest-check "anonymous login stops if chroot fails"
    (= 0 (in-child
	  #'(lambda ()
	      (excl:without-package-locks
		(setf (fdefinition 'chroot)
		  #'(lambda (dir)
		      (error "simulated chroot(~a) failure" dir))))
	      (new-anonymous-client)
	      (let ((*denied-users* nil))
		;; As cmd-user would, but with a home we control.
		(setf (user *client*) "nobody"
		      (anonymous *client*) t
		      (pwent *client*) (nobody-pwent (tmp "anon")))
		(multiple-value-bind (reply result) (cmd "PASS me@example.com")
		  (and (contains reply "421")
		       (eq result :quit)
		       (not (logged-in *client*)))))))))

  (deftest-check "a locked account (shadow \"*\") can't log in"
    (= 0 (in-child
	  #'(lambda ()
	      (new-anonymous-client)
	      (cmd "USER nobody")
	      (and (reply-code-p (cmd "PASS anything") "530")
		   (not (logged-in *client*))))))))

;;; Driver

(defun run-tests (&key privileged)
  (setf *passes* 0 *failures* nil *skips* nil)
  (when (and privileged (/= 0 (geteuid)))
    (format t "~&test-privileged must be run as root.~%")
    (exit 2 :quiet t))
  (make-tree)
  (unwind-protect
      (progn
	(set-test-config)
	;; An error that escapes a group is reported as a failure and the
	;; remaining groups still run.  (In -batch mode an unhandled error
	;; would exit at once, skipping the cleanup below.)
	(dolist (group (if privileged
			   '(test-privileged)
			 '(test-functions test-get-request test-logging
			   test-login test-port test-restricted
			   test-conversions test-message-files test-pids
			   test-connection-limit test-sessions)))
	  (handler-case (funcall group)
	    (error (c)
	      (report (format nil "~(~a~) didn't finish" group)
		      (format nil "error: ~a" c))))))
    (ignore-errors (close *srv*))
    (ignore-errors (close *cli*))
    (chdir "/")
    (remove-tree))
  (format t "~&~%~d passed, ~d failed, ~d skipped~%"
	  *passes* (length *failures*) (length *skips*))
  (dolist (f (reverse *failures*))
    (format t "  failed: ~a~%" f))
  (exit (if *failures* 1 0) :quiet t))
