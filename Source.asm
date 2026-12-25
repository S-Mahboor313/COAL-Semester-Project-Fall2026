INCLUDE Irvine32.inc


; -------------------- constants --------------------
MAX_INPUT = 255
BUF_SIZE EQU MAX_INPUT + 1
MED_MIN = 3
HIGH_MIN = 6
MAGIC_BYTES = 8


; ------------------- prototypes --------------------
PrintStr PROTO, pText:PTR BYTE
GetInput PROTO, pPrompt:PTR BYTE
Normalize PROTO, pSrc:PTR BYTE, pDst:PTR BYTE
CountChar PROTO, pStr:PTR BYTE, theChar:DWORD
MatchAt PROTO, pText:PTR BYTE, pNeedle:PTR BYTE, nLen:DWORD
FindSubstring PROTO, pHay:PTR BYTE, pNeedle:PTR BYTE
StartsWith PROTO, pStr:PTR BYTE, pPrefix:PTR BYTE
AddFinding PROTO, pPrefix:PTR BYTE, pText:PTR BYTE, pts:DWORD
ScanPatterns PROTO, pInput:PTR BYTE, pTable:PTR BYTE, pPrefix:PTR BYTE
PrintVerdict PROTO, score:DWORD
UpdateStats PROTO, score:DWORD, level:DWORD, pKind:PTR BYTE
FinishCheck PROTO, pKind:PTR BYTE
PrintReport PROTO
HostIsIP PROTO, pStr:PTR BYTE
CheckURL PROTO
GetExtension PROTO, pName:PTR BYTE
BuildExtToken PROTO, pExtension:PTR BYTE
ReadMagic PROTO, pName:PTR BYTE
PrintHexBytes PROTO, nBytes:DWORD
MatchSignature PROTO, nRead:DWORD
CheckInjection PROTO
CheckFile PROTO



.DATA
; --------------------- buffers ---------------------
	inputBuf BYTE BUF_SIZE DUP(0)
	workBuf BYTE BUF_SIZE DUP(0)
	fileBuf BYTE MAGIC_BYTES DUP(0)
	extTok BYTE 16 DUP(0)
	

; ---------------------- stats ----------------------
	currScore DWORD 0
	catFlags DWORD 0
	totalChecked DWORD 0
	totalFlagged DWORD 0
	highScore DWORD 0
	highKind DWORD 0
	highItem BYTE BUF_SIZE DUP(0)
	

; -------------------- menu text -------------------- 
	banner BYTE " ======================================================", 0Dh, 0Ah
		   BYTE "                SECURITY ANALYST TOOLKIT", 0Dh, 0Ah
		   BYTE " ======================================================", 0Dh, 0Ah, 0Dh, 0Ah, 0

	menutext BYTE  "    SELECT AN OPTION:", 0Dh, 0Ah
			 BYTE  "        (1) SCAN A URL,", 0Dh, 0Ah
			 BYTE  "        (2) SCAN AN INPUT STRING (XSS / SQL Injection),", 0Dh, 0Ah
			 BYTE  "        (3) SCAN A FILE FOR SPOOFING,", 0Dh, 0Ah
			 BYTE  "        (4) GET CURRENT REPORT,", 0Dh, 0Ah
			 BYTE  "        (5) GET FINAL REPORT AND EXIT.", 0Dh, 0Ah
			 BYTE  "    YOUR CHOICE:  ", 0

	wrongOp BYTE "    INVALID OPTION! CHOOSE AGAIN.", 0Dh, 0Ah, 0
	exitMsg BYTE "    EXITING......", 0Dh, 0Ah, 0

	urlPrompt BYTE "    ENTER A URL: ", 0
	injPrompt BYTE "    ENTER AN INPUT STRING: ", 0
	filePrompt BYTE "    ENTER A FILE NAME: ", 0

	emptyMsg BYTE "    NOTHING ENTERED.", 0Dh, 0Ah, 0
	emptyStr BYTE 0


; --------------- shared output text ----------------
	findingsMsg BYTE "    FINDINGS:", 0Dh, 0Ah, 0
	nothingMsg BYTE "    (nothing suspicious found)", 0Dh, 0Ah, 0
	hitOpen BYTE "    [+", 0
	hitClose BYTE "] ", 0
	scoreMsg BYTE "    RISK SCORE: ", 0
	verdictMSG BYTE "    VERDICT: ", 0
	txtLow BYTE "LOW RISK", 0
	txtMed BYTE "MEDIUM RISK", 0
	txtHigh BYTE "HIGH RISK", 0
	kindURL BYTE "Phishing URL", 0
	kindInj BYTE "Injection scan", 0
	kindFile BYTE "File check", 0


; ----------------- URL module text -----------------
	sHttp BYTE "http://", 0
	rAt BYTE "contains '@' (text before it is ignored by browsers)", 0
	rHttp BYTE "uses http:// instead of https:// (no encryption)", 0
	rLong BYTE "URL is very long (over 75 characters)", 0
	rDots BYTE "too many dots (over 4) - possible subdomain trick", 0
	rHyphens BYTE "multiple hyphens in the URL", 0
	rIP BYTE "host is a raw IP address instead of a domain name", 0
	lblKeyword BYTE "suspicious keyword: ", 0
	lblDomain BYTE "suspicious domain pattern: ", 0


; -------------- injection module text --------------
	normMsg BYTE "    NORMALIZED INPUT: ", 0
	lblSql BYTE "SQL injection pattern: ", 0
	lblXss BYTE "XSS pattern: ", 0
	catSql BYTE "    CATEGORY   : SQL injection", 0Dh, 0Ah, 0
	catXss BYTE "    CATEGORY   : Cross-site scripting (XSS)", 0Dh, 0Ah, 0


; ---------------- file module text -----------------
	noFileMsg BYTE "    ERROR: could not open or read that file.", 0Dh, 0Ah, 0
	extLabel BYTE "    EXTENSION  : ", 0
	noneMsg BYTE "(none)", 0
	bytesLabel BYTE "    FIRST BYTES: ", 0
	emptyFileMsg BYTE "(file is empty)", 0
	detectedLabel BYTE "    DETECTED   : ", 0
	matchMsg BYTE "      Extension matches the detected type.", 0Dh, 0Ah, 0
	unknownMsg BYTE "      No known signature (normal for plain text files).", 0Dh, 0Ah, 0
	rExeDisguised BYTE "EXECUTABLE disguised with a non-executable extension!", 0
	rMismatch BYTE "extension does not match the detected file type", 0
	rNoExt BYTE "file has no extension but has a known signature", 0
	rNoSig BYTE "extension claims a known type but no matching signature found", 0


; ------------------- report text -------------------
	repHeader BYTE "    ========== SESSION REPORT ==========", 0Dh, 0Ah, 0
	repChecked BYTE "    INPUTS CHECKED        : ", 0
	repFlagged BYTE "    FLAGGED (MEDIUM/HIGH) : ", 0
	repPctOpen BYTE " (", 0
	repPctClose BYTE "%)", 0
	repHighest BYTE "    HIGHEST-RISK ITEM     : ", 0
	repNone BYTE "none (no risky input yet)", 0Dh, 0Ah, 0
	repOpen BYTE " (", 0
	repClose BYTE ")", 0Dh, 0Ah, 0
	repItem BYTE "    ITEM                  : ", 0
	repEnd BYTE "    ====================================", 0Dh, 0Ah, 0


; ----------------- patterns check ------------------
	urlKeywords BYTE "login", 0, 2
				BYTE "signin", 0, 2
				BYTE "verify", 0, 2
				BYTE "secure", 0, 2
				BYTE "update", 0, 2
				BYTE "account", 0, 2
				BYTE "password", 0, 2
				BYTE "confirm", 0, 2
				BYTE "suspend", 0, 2
				BYTE "wallet", 0, 2
				BYTE "bank", 0, 2
				BYTE 0

	urlDomains BYTE ".xyz", 0, 1
			   BYTE ".tk", 0, 1
			   BYTE ".top", 0, 1
			   BYTE ".click", 0, 1
               BYTE "xn--", 0, 2
               BYTE 0

	sqlTbl BYTE "' or ", 0, 2
	       BYTE "'='", 0, 4
	       BYTE "1=1", 0, 2
	       BYTE "union select", 0, 6
	       BYTE "drop table", 0, 6
		   BYTE "insert into", 0, 3
	       BYTE "delete from", 0, 3
		   BYTE "xp_cmdshell", 0, 6
		   BYTE "information_schema", 0, 4
	       BYTE "waitfor delay", 0, 4
	       BYTE "sleep(", 0, 3
	       BYTE "benchmark(", 0, 3
	       BYTE "'--", 0, 2
	       BYTE "--", 0, 2
		   BYTE 0

	xssTbl BYTE "<script", 0, 5
	       BYTE "</script", 0, 3
	       BYTE "javascript:", 0, 4
	       BYTE "onerror=", 0, 4
		   BYTE "onload=", 0, 4
	       BYTE "onclick=", 0, 3
		   BYTE "onmouseover=", 0, 3
	       BYTE "<iframe", 0, 4
		   BYTE "<svg", 0, 2
	       BYTE "<img", 0, 1
		   BYTE "alert(", 0, 2
		   BYTE "eval(", 0, 3
		   BYTE "document.cookie", 0, 4
	       BYTE 0


; -------------- file signatures check --------------
	dMZ BYTE "Windows executable (MZ header)", 0
	xMZ BYTE " exe dll sys scr com ocx ", 0
	dPDF BYTE "PDF document", 0
	xPDF BYTE " pdf ", 0
	dZIP BYTE "ZIP-based file (zip / Office / jar)", 0
	xZIP BYTE " zip docx xlsx pptx jar apk odt ods odp epub ", 0
	dPNG BYTE "PNG image", 0
	xPNG BYTE " png ", 0
	dJPG BYTE "JPEG image", 0
	xJPG BYTE " jpg jpeg jpe jfif ", 0
	dGIF BYTE "GIF image", 0
	xGIF BYTE " gif ", 0
	dELF BYTE "ELF executable (Linux)", 0
	xELF BYTE " elf so out ", 0
	dRAR BYTE "RAR archive", 0
	xRAR BYTE " rar ", 0
	d7Z BYTE "7-Zip archive", 0
	x7Z BYTE " 7z ", 0
	dGZ BYTE "GZIP archive", 0
	xGZ BYTE " gz tgz ", 0
	dBMP BYTE "BMP image", 0
	xBMP BYTE " bmp ", 0
	dOLE BYTE "Legacy Office / OLE file", 0
	xOLE BYTE " doc xls ppt msi msg ", 0


; -------------- file signature arrays --------------
	sigVal DWORD 00005A4Dh,  46445025h, 04034B50h, 474E5089h,
				 00FFD8FFh,  38464947h, 464C457Fh, 21726152h,
				 0AFBC7A37h, 00008B1Fh, 00004D42h, 0E011CFD0h

	sigLen   BYTE 2, 4, 4, 4, 3, 4, 4, 4, 4, 2, 2, 4
	sigIsExe BYTE 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0

	sigDesc DWORD OFFSET dMZ,  OFFSET dPDF, OFFSET dZIP, OFFSET dPNG,
				  OFFSET dJPG, OFFSET dGIF, OFFSET dELF, OFFSET dRAR,
				  OFFSET d7Z,  OFFSET dGZ,  OFFSET dBMP, OFFSET dOLE

	sigExts DWORD OFFSET xMZ,  OFFSET xPDF, OFFSET xZIP, OFFSET xPNG,
				  OFFSET xJPG, OFFSET xGIF, OFFSET xELF, OFFSET xRAR,
				  OFFSET x7Z,  OFFSET xGZ,  OFFSET xBMP, OFFSET xOLE



.CODE

; ==================================================
; ----------- STRING HANDLING PROCEDURES -----------
; ==================================================
	
; --------------------------------------------------
	PrintStr PROC USES EDX, pText:PTR BYTE
; -> prints a null-terminated string
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV EDX, pText
		CALL WriteString
		RET
	PrintStr ENDP
; --------------------------------------------------


; --------------------------------------------------
	GetInput PROC USES ECX EDX, pPrompt:PTR BYTE
; -> prints a prompt and reads one line to inputBuf
; -> prints a message if nothing typed
; -> returns EAX = number of characters typed
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE PrintStr, pPrompt
		MOV EDX, OFFSET inputBuf
		MOV ECX, MAX_INPUT
		CALL ReadString
		CMP EAX, 0
		JNE gotText
		INVOKE PrintStr, ADDR emptyMsg
gotText:
		RET
	GetInput ENDP
; --------------------------------------------------


; --------------------------------------------------
	Normalize PROC USES EAX EBX ESI EDI, pSrc:PTR BYTE, pDst:PTR BYTE
; -> converts text to lowercase
; -> collapses tabs/ extra spaces
; -> removes leading and trailing spaces
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV ESI, pSrc
		MOV EDI, pDst
		MOV BL, 1
nextChar:
		MOV AL, [ESI]
		INC ESI
		CMP AL, 0
		JE finish
		CMP AL, ' '
		JE isSpace
		CMP AL, 9 ; Tab-Space!
		JE isSpace
		CMP AL, 'A'
		JB store
		CMP AL, 'Z'
		JA store
		OR AL, 20h ; Turn to lowercase
store:
		MOV [EDI], AL
		INC EDI
		MOV BL, 0
		JMP nextChar
isSpace:
		CMP BL, 1
		JE nextChar ; Skipping repeated spaces
		MOV BYTE PTR [EDI], ' '
		INC EDI
		MOV BL, 1
		JMP nextChar
finish:
		CMP BL, 1
		JNE terminate
		CMP EDI, pDst
		JE terminate	; Nothing written
		DEC EDI			; Dropping trailing space
terminate:
		MOV BYTE PTR [EDI], 0
		RET
	Normalize ENDP
; --------------------------------------------------


; --------------------------------------------------
	CountChar PROC USES EBX ESI, pStr:PTR BYTE, theChar:DWORD
; -> counts occurences of theChar in pStr
; -> returns EAX = count
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV ESI, pStr
		MOV BL, BYTE PTR theChar
		XOR EAX, EAX
countLoop:
		CMP BYTE PTR [ESI], 0
		JE countDone
		CMP BL, [ESI]
		JNE countNext
		INC EAX
countNext:
		INC ESI
		JMP countLoop
countDone:
		RET
	CountChar ENDP
; --------------------------------------------------


; --------------------------------------------------
	MatchAt PROC USES ECX ESI EDI, pText:PTR BYTE, pNeedle:PTR BYTE, nLen:DWORD
; -> checks for a needle in a haystack beginning at a certain position
; -> checks first nLen bytes in pText
; -> returns EAX = 1 if matches pNeedle, else EAX = 0
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV ESI, pText
		MOV EDI, pNeedle
		MOV ECX, nLen
cmpLoop:
		MOV AL, [ESI]
		CMP AL, [EDI]
		JNE noMatch			; mismatch occurs
		INC ESI
		INC EDI
		LOOP cmpLoop

		MOV EAX, 1
		RET

noMatch:
		MOV EAX, 0
		RET
	MatchAt ENDP
; --------------------------------------------------


; --------------------------------------------------
	FindSubstring PROC USES EBX ECX EDX, pHay:PTR BYTE, pNeedle:PTR BYTE
; -> checks for pNeedle inside pHay
; -> returns EAX = 1 if pNeedle occurs anywhere inside pHay, else returns EAX = 0
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE Str_length, pNeedle
		MOV EBX, EAX	; length of pNeedle in EAX
		CMP EBX, 0
		JE notFound
		INVOKE Str_length, pHay
		SUB EAX, EBX		; last valid start index
		JL notFound			; hay smaller than needle 
		MOV ECX, EAX
		INC ECX
		MOV EDX, pHay
tryPos:
		INVOKE MatchAt, EDX, pNeedle, EBX
		CMP EAX, 1
		JE found
		INC EDX
		LOOP tryPos
notFound:
		MOV EAX, 0
		RET
found:
		MOV EAX, 1
		RET
	FindSubstring ENDP
; --------------------------------------------------


; --------------------------------------------------
	StartsWith PROC, pStr:PTR BYTE, pPrefix:PTR BYTE
; -> returns EAX = 1 if pStr begins with pPrefix
; -> returns EAX = 0 if pStr doesn't begin with pPrefix
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE Str_length, pPrefix
		CMP EAX, 0
		JE noPrefix
		INVOKE matchAt, pStr, pPrefix, EAX
noPrefix:
		RET
	StartsWith ENDP
; --------------------------------------------------



; ==================================================
; --- PATTERN MATCHING AND REPORTING PROCEDURES ----
; ==================================================

; --------------------------------------------------
	AddFinding PROC USES EAX EDX, pPrefix:PTR BYTE, pText:PTR BYTE, pts:DWORD
; -> prints finding of a pattern matching plus the score
; -> adds the score to curScore
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE PrintStr, ADDR hitOpen
		MOV EAX, pts
		CALL WriteDec
		INVOKE PrintStr, ADDR hitClose
		INVOKE PrintStr, pPrefix
		INVOKE PrintStr, pText
		CALL Crlf
		MOV EAX, pts
		ADD currScore, EAX
		RET
	AddFinding ENDP
; --------------------------------------------------


; --------------------------------------------------
	ScanPatterns PROC USES EBX EDX ESI EDI, pInput:PTR BYTE, pTable:PTR BYTE, pPrefix:PTR BYTE
; -> walks input through a pattern table to check for matches
; -> scores and reports every hit
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV ESI, pTable
nextEntry:
		CMP BYTE PTR [ESI], 0
		JE scanDone
		INVOKE FindSubstring, pInput, ESI
		MOV EBX, EAX
		MOV EDI, ESI
		INVOKE Str_length, ESI
		ADD ESI, EAX
		MOVZX EDX, BYTE PTR [ESI+1]
		CMP EBX, 0
		JE skipEntry
		INVOKE AddFinding, pPrefix, EDI, EDX
skipEntry:
		ADD ESI, 2
		JMP nextEntry
scanDone:
		RET
	ScanPatterns ENDP
; --------------------------------------------------


; --------------------------------------------------
	PrintVerdict PROC USES EDX, score:DWORD
; -> prints score and a coloured verdict (red / yellow / green)
; -> returns EAX = 0 for LOW, EAX = 1 for MEDIUM, EAX = 2 for HIGH
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		CALL Crlf
		INVOKE PrintStr, ADDR scoreMsg
		MOV EAX, score
		CALL WriteDec
		CALL Crlf
		INVOKE PrintStr, ADDR verdictMsg
		MOV EAX, score
		CMP EAX, HIGH_MIN
		JAE pvHigh
		CMP EAX, MED_MIN
		JAE pvMed
		MOV EAX, lightGreen
		CALL SetTextColor
		INVOKE PrintStr, ADDR txtLow
		MOV EAX, white
		CALL SetTextColor
		CALL Crlf
		MOV EAX, 0
		RET
pvMed:
		MOV EAX, yellow
		CALL SetTextColor
		INVOKE PrintStr, ADDR txtMed
		MOV EAX, white
		CALL SetTextColor
		CALL Crlf
		MOV EAX, 1
		RET
pvHigh:
		MOV EAX, lightRed
		CALL SetTextColor
		INVOKE PrintStr, ADDR txtHigh
		MOV EAX, white
		CALL SetTextColor
		CALL Crlf
		MOV EAX, 2
		RET
	PrintVerdict ENDP
; --------------------------------------------------


; --------------------------------------------------
	UpdateStats PROC USES EAX, score:DWORD, level:DWORD, pKind:PTR BYTE
; -> updates session counters and highest risk item
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INC totalChecked
		CMP level, 1
		JB usNoFlag
		INC totalFlagged		; only medium or high is flagged
usNoFlag:
		MOV EAX, score
		CMP EAX, highScore
		JBE usDone
		MOV highScore, EAX
		MOV EAX, pKind
		MOV highKind, EAX
		INVOKE Str_copy, ADDR inputBuf, ADDR highItem
usDone:
		RET
	UpdateStats ENDP
; --------------------------------------------------


; --------------------------------------------------
	FinishCheck PROC USES EBX, pKind:PTR BYTE
; -> called at end of every module
; -> prints verdict, then statistics
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE PrintVerdict, currScore
		MOV EBX, EAX
		INVOKE UpdateStats, currScore, EBX, pKind
		RET
	FinishCheck ENDP
; --------------------------------------------------


; --------------------------------------------------
	PrintReport PROC
; -> prints the session report
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		CALL Crlf
		INVOKE PrintStr, ADDR repHeader
		INVOKE PrintStr, ADDR repChecked
		MOV EAX, totalChecked
		CALL WriteDec
		CALL Crlf
		INVOKE PrintStr, ADDR repFlagged
		MOV EAX, totalFlagged
		CALL WriteDec
		CMP totalChecked, 0
		JE noPercent

		INVOKE PrintStr, ADDR repPctOpen		; calculating percentage of checks flagged
		MOV EAX, totalFlagged
		MOV EBX, 100
		mul EBX
		DIV totalChecked
		CALL WriteDec
		INVOKE PrintStr, ADDR repPctClose

noPercent:
		CALL Crlf
		INVOKE PrintStr, ADDR repHighest
		CMP highScore, 0
		JNE haveHigh
		INVOKE PrintStr, ADDR repNone
		JMP reportEnd
haveHigh:
		MOV EAX, highScore
		CALL WriteDec
		INVOKE PrintStr, ADDR repOpen
		INVOKE PrintStr, highKind
		INVOKE PrintStr, ADDR repClose
		INVOKE PrintStr, ADDR repItem
		INVOKE PrintStr, ADDR highItem
		CALL Crlf
reportEnd:
		INVOKE PrintStr, ADDR repEnd
		RET
	PrintReport ENDP
; --------------------------------------------------



; ==================================================
; ------------ URL DETECTION PROCEDURES ------------
; ==================================================

; --------------------------------------------------
	HostIsIP PROC USES EBX ECX ESI, pStr:PTR BYTE
; -> checks if host in a URL is an IP address
; -> returns EAX = 1 of hpst is IP, otherwise EAX = 0
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV ESI, pStr
findScheme:						; looks for '://'
		MOV AL, [ESI]
		CMP AL, 0
		JE noScheme
		CMP AL, ':'
		JNE nextC
		CMP BYTE PTR [ESI+1], '/'
		JNE nextC
		CMP BYTE PTR [ESI+2], '/'
		JNE nextC
		ADD ESI, 3
		JMP hostStart
nextC:
		INC ESI
		JMP findScheme
noScheme:
		MOV ESI, pStr
hostStart:
		XOR ECX, ECX		; keeps count of dots ('.')
		XOR EBX, EBX		; keeps length of the host
hostLoop:
		MOV AL, [ESI]
		CMP AL, 0
		JE hostEnd
		CMP AL, '/'
		JE hostEnd
		CMP AL, ':'
		JE hostEnd
		CMP AL, '.'
		JNE chkDigit
		INC ECX
		JMP nextHost
chkDigit:
		CMP AL, '0'
		JB notIP
		CMP AL, '9'
		JA notIP
nextHost:
		INC EBX
		INC ESI
		JMP hostLoop
hostEnd:
		CMP ECX, 3
		JNE notIP			; IP Address contains exactly 3 dots
		CMP EBX, 7
		JB notIP			; smallest IP = 7 characters "1.1.1.1"
		MOV EAX, 1
		RET
notIP:
		MOV EAX, 0
		RET
	HostIsIP ENDP
; --------------------------------------------------


; --------------------------------------------------
	CheckURL PROC
; -> complete URL checking procedure
; -> prompts user to enter a URL
; -> scans the entered URL and prints verdict
; -> calls relevant procedures to update statistics
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		INVOKE GetInput, ADDR urlPrompt
		CMP EAX, 0
		JE urlExit
		INVOKE Normalize, ADDR inputBuf, ADDR workBuf
		MOV currScore, 0
		CALL Crlf
		INVOKE PrintStr, ADDR findingsMsg

		INVOKE CountChar, ADDR workBuf, '@'				; rule 1: checks for '@' symbol
		CMP EAX, 0
		JE urlR2
		INVOKE AddFinding, ADDR emptyStr, ADDR rAt, 3

urlR2:
		INVOKE StartsWith, ADDR workBuf, ADDR sHttp		; rule 2: checks for plain "http://"
		CMP EAX, 0
		JE urlR3
		INVOKE AddFinding, ADDR emptyStr, ADDR rHttp, 1

urlR3:
		INVOKE Str_length, ADDR workBuf					; rule 3: checks if URL is very long
		CMP EAX, 75
		JBE urlR4
		INVOKE AddFinding, ADDR emptyStr, ADDR rLong, 1

urlR4:
		INVOKE CountChar, ADDR workBuf, '.'				; rule 4: checks for too many dots
		CMP EAX, 4
		JBE urlR5
		INVOKE AddFinding, ADDR emptyStr, ADDR rDots, 2

urlR5:
		INVOKE CountChar, ADDR workBuf, '-'				; rule 5: checks for two or more hyphens
		CMP EAX, 2
		JB urlR6
		INVOKE AddFinding, ADDR emptyStr, ADDR rHyphens, 1

urlR6:
		INVOKE HostIsIP, ADDR workBuf					; rule 6: checks for IP address host
		CMP EAX, 0
		JE urlR7
		INVOKE AddFinding, ADDR emptyStr, ADDR rIP, 3

urlR7:
		INVOKE ScanPatterns, ADDR workBuf, ADDR urlKeywords, ADDR lblKeyword
		INVOKE ScanPatterns, ADDR workBuf, ADDR urlDomains, ADDR lblDomain

		CMP currScore, 0
		JNE urlFinish
		INVOKE PrintStr, ADDR nothingMsg
urlFinish:
		INVOKE FinishCheck, ADDR kindURL
urlExit:
		RET
	CheckURL ENDP
; --------------------------------------------------



; ==================================================
; --------- INJECTION SCANNING PROCEDURES ----------
; ==================================================

; --------------------------------------------------
	CheckInjection PROC
; -> complete injection checking procedure
; -> prompts user to enter an input statement
; -> scans the input and prints verdict
; -> calls relevant procedures to update statistics
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		LOCAL sqlScore:DWORD
		INVOKE GetInput, ADDR injPrompt
		CMP EAX, 0
		JE injExit
		INVOKE Normalize, ADDR inputBuf, ADDR workBuf
		MOV currScore, 0
		MOV catFlags, 0
		CALL Crlf
		INVOKE PrintStr, ADDR normMsg
		INVOKE PrintStr, ADDR workBuf
		CALL Crlf
		INVOKE PrintStr, ADDR findingsMsg

		INVOKE ScanPatterns, ADDR workBuf, ADDR sqlTbl, ADDR lblSql
		MOV EAX, currScore
		MOV sqlScore, EAX
		CMP EAX, 0
		JE injXss
		OR catFlags, 1			; bit 0 = SQL hit

injXss:
		INVOKE ScanPatterns, ADDR workBuf, ADDR xssTbl, ADDR lblXss
		MOV EAX, currScore
		CMP EAX, sqlScore
		JBE injReport			; no extra points = no XSS hits
		OR catFlags, 2			; bit 1 = XSS hit

injReport:
		CMP currScore, 0
		JNE injCategories
		INVOKE PrintStr, ADDR nothingMsg
		JMP injFinish
injCategories:
		CALL Crlf
		TEST catFlags, 1
		JZ injCatXss
		INVOKE PrintStr, ADDR catSql
injCatXss:
		TEST catFlags, 2
		JZ injFinish
		INVOKE PrintStr, ADDR catXss
injFinish:
		INVOKE FinishCheck, ADDR kindInj
injExit:
		RET
	CheckInjection ENDP
; --------------------------------------------------



; ==================================================
; ----- FILE HANDLING AND SCANNING PROCEDURES ------
; ==================================================

; --------------------------------------------------
	GetExtension PROC USES EDX ESI, pName:PTR BYTE
; -> returns EAX = pointer to the text after the last '.' in file name
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV EAX, OFFSET emptyStr
		MOV ESI, pName
scanName:
		MOV DL, [ESI]
		CMP DL, 0
		JE extDone
		CMP DL, '.'
		JNE notDot
		MOV EAX, ESI
		INC EAX
		JMP advance
notDot:
		CMP DL, '\'
		JE resetExt
		CMP DL, '/'
		JNE advance
resetExt:
		MOV EAX, OFFSET emptyStr
advance:
		INC ESI
		JMP scanName
extDone:
		RET
	GetExtension ENDP
; --------------------------------------------------


; --------------------------------------------------
	BuildExtToken PROC USES EAX ECX ESI EDI, pExtension:PTR BYTE
; -> builds " ext " (space, up to 8 extension characters, space) in extTok
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		MOV EDI, OFFSET extTok
		MOV BYTE PTR [EDI], ' '
		INC EDI
		MOV ESI, pExtension
		MOV ECX, 8
copyExt:
		MOV AL, [ESI]
		CMP AL, 0
		JE finishTok
		MOV [EDI], AL
		INC ESI
		INC EDI
		LOOP copyExt
finishTok:
		MOV BYTE PTR [EDI], ' '
		MOV BYTE PTR [EDI+1], 0
		RET
	BuildExtToken ENDP
; --------------------------------------------------


; --------------------------------------------------
	ReadMagic PROC USES EBX ECX EDX, pName:PTR BYTE
; -> reads first few bytes of a file into fileBuf
; -> returns EAX = bytes read, or -1 if file couldn't be read
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		LOCAL hFile:DWORD
		MOV DWORD PTR [fileBuf], 0		; clearing previous bytes
		MOV DWORD PTR [fileBuf+4], 0
		MOV EDX, pName
		CALL OpenInputFile
		CMP EAX, INVALID_HANDLE_VALUE
		JE openFail
		MOV hFile, EAX
		MOV EDX, OFFSET fileBuf
		MOV ECX, MAGIC_BYTES
		CALL ReadFromFile
		JC readFail
		MOV EBX, EAX					; keeping the byte count
		MOV EAX, hFile
		CALL CloseFile
		MOV EAX, EBX
		RET
readFail:
		MOV EAX, hFile
		CALL CloseFile
openFail:
		MOV EAX, -1
		RET
	ReadMagic ENDP
; --------------------------------------------------


; --------------------------------------------------
	PrintHexBytes PROC USES EAX EBX ESI, nBytes:DWORD
; -> prints first n bytes of fileBuf as hex
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		XOR ESI, ESI
hexLoop:
		CMP ESI, nBytes
		JAE hexDone
		PUSH ESI						; preserving index across irvine calls
		MOVZX EAX, fileBuf[ESI]
		MOV EBX, 1						; prints only 2 hex digits
		CALL WriteHexB
		MOV AL, ' '
		CALL WriteChar
		POP ESI
		INC ESI
		JMP hexLoop
hexDone:
		RET
	PrintHexBytes ENDP
; --------------------------------------------------


; --------------------------------------------------
	MatchSignature PROC USES EBX ECX EDX ESI, nRead:DWORD
; -> scans fileBuf against signature table
; -> returns EAX = row of signature table that matches
; -> returns EAX = -1 if no row matches
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		XOR ESI, ESI					; stores row index
sigLoop:
		CMP ESI, LENGTHOF sigVal
		JAE noSig
		MOVZX EBX, sigLen[ESI]			; signature length (in bytes)
		CMP EBX, nRead
		JA nextSig						; file shorter than the signature
		MOV ECX, 4
		SUB ECX, EBX
		SHL ECX, 3						; CL = 8 * (4 - length) bits to drop
		MOV EDX, -1
		SHR EDX, CL						; mask keeps only n low bytes, where n = length
		MOV EAX, DWORD PTR fileBuf
		AND EAX, EDX
		CMP EAX, sigVal[ESI*4]
		JE sigFound
nextSig:
		INC ESI
		JMP sigLoop
noSig:
		MOV EAX, -1
		RET
sigFound:
		MOV EAX, ESI
		RET
	MatchSignature ENDP
; --------------------------------------------------


; --------------------------------------------------
	CheckFile PROC USES ESI
; -> complete file spoofing check procedure
; -> prompts user to enter a file name
; -> scans the file and prints verdict
; -> calls relevant procedures to update statistics
; -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
		LOCAL nRead:DWORD, extPtr:DWORD, sigRow:DWORD
		INVOKE GetInput, ADDR filePrompt
		CMP EAX, 0
		JE fileExit
		INVOKE Normalize, ADDR inputBuf, ADDR workBuf
		INVOKE GetExtension, ADDR workBuf
		MOV extPtr, EAX
		INVOKE ReadMagic, ADDR inputBuf
		CMP EAX, -1
		JNE readOk
		INVOKE PrintStr, ADDR noFileMsg
		JMP fileExit
readOk:
		MOV nRead, EAX

		CALL Crlf
		INVOKE PrintStr, ADDR extLabel		; printing extension
		MOV ESI, extPtr
		CMP BYTE PTR [ESI], 0
		JNE showExt
		INVOKE PrintStr, ADDR noneMsg
		JMP extShown
showExt:
		MOV AL, '.'
		CALL WriteChar
		INVOKE PrintStr, extPtr
extShown:
		CALL Crlf
		INVOKE PrintStr, ADDR bytesLabel
		CMP nRead, 0
		JNE hasBytes
		INVOKE PrintStr, ADDR emptyFileMsg
		JMP bytesShown
hasBytes:
		INVOKE PrintHexBytes, nRead
bytesShown:
		CALL Crlf

		INVOKE BuildExtToken, extPtr
		INVOKE MatchSignature, nRead
		MOV sigRow, EAX
		MOV currScore, 0
		CALL Crlf
		INVOKE PrintStr, ADDR findingsMsg
		CMP sigRow, -1
		JE noSignature

		INVOKE PrintStr, ADDR detectedLabel
		MOV ESI, sigRow
		MOV EAX, sigDesc[ESI*4]
		INVOKE PrintStr, EAX
		CALL Crlf
		CMP BYTE PTR [extTok+1], ' '
		JE noExtension
		MOV EAX, sigExts[ESI*4]
		INVOKE FindSubstring, EAX, ADDR extTok
		CMP EAX, 0
		JNE extMatches
		CMP sigIsExe[ESI], 0
		JE mismatchLow
		INVOKE AddFinding, ADDR emptyStr, ADDR rExeDisguised, 8
		JMP fileFinish
mismatchLow:
		INVOKE AddFinding, ADDR emptyStr, ADDR rMismatch, 2
		JMP fileFinish
noExtension:
		INVOKE AddFinding, ADDR emptyStr, ADDR rNoExt, 3
		JMP fileFinish
extMatches:
		INVOKE PrintStr, ADDR matchMsg
		JMP fileFinish

noSignature:					; no signatures matched
		XOR ESI, ESI
unkLoop:						; checking if extension claims a known type
		CMP ESI, LENGTHOF sigVal
		JAE unknownType
		MOV EAX, sigExts[ESI*4]
		INVOKE FindSubstring, EAX, ADDR extTok
		CMP EAX, 0
		JNE claimsKnown
		INC ESI
		JMP unkLoop
claimsKnown:
		INVOKE AddFinding, ADDR emptyStr, ADDR rNoSig, 3
		JMP fileFinish
unknownType:
		INVOKE PrintStr, ADDR unknownMsg

fileFinish:
		INVOKE finishCheck, ADDR kindFile
fileExit:
		RET
	CheckFile ENDP
; --------------------------------------------------



; ==================================================
; ----------------- MAIN MENU LOOP -----------------
; ==================================================

	MAIN PROC
menu_:
		CALL ClrScr
		INVOKE PrintStr, ADDR banner
		INVOKE PrintStr, ADDR menuText

		CALL ReadChar
		CALL WriteChar			; to echo the key entered
		CALL Crlf

		CMP AL, '1'
		JE op1
		CMP AL, '2'
		JE op2
		CMP AL, '3'
		JE op3
		CMP AL, '4'
		JE op4
		CMP AL, '5'
		JE op5

		INVOKE PrintStr, ADDR wrongOp
		CALL WaitMsg
		JMP menu_

op1:
		CALL CheckURL
		CALL WaitMsg
		JMP menu_
op2:
		CALL CheckInjection
		CALL WaitMsg
		JMP menu_
op3:
		CALL CheckFile
		CALL WaitMsg
		JMP menu_
op4:
		CALL PrintReport
		CALL WaitMsg
		JMP menu_
op5:
		CALL PrintReport
		INVOKE PrintStr, ADDR exitMsg
		CALL WaitMsg
		EXIT
	MAIN ENDP

	END MAIN