-- Analizador EPUB: droplet que analiza libros con el motor de Contents/Resources/motor.
-- build.sh sustituye los marcadores de Python y de la carpeta de informes por rutas absolutas.

property pythonPath : "__PYTHON__"
property informesDir : "__INFORMES__"

on run
	set respuesta to display dialog "Arrastra libros sobre este icono para analizarlos" buttons {"Cancelar", "Elegir archivos…"} default button "Elegir archivos…" with title "Analizador EPUB"
	if button returned of respuesta is "Cancelar" then return
	try
		set elegidos to choose file with multiple selections allowed with prompt "Elige los libros a analizar"
	on error number errNum
		if errNum is -128 then return
		error number errNum
	end try
	my analizar(elegidos)
end run

on open theItems
	my analizar(theItems)
end open

on analizar(theItems)
	-- Python debe existir en la ruta fija; si no, no se intenta nada más.
	set pythonOk to true
	try
		do shell script "test -x " & quoted form of pythonPath
	on error
		set pythonOk to false
	end try
	if not pythonOk then
		display dialog "No encuentro Python en " & pythonPath & ". Instala Python 3 desde python.org y vuelve a ejecutar app/build.sh" buttons {"OK"} default button "OK" with icon stop with title "Analizador EPUB"
		return
	end if

	set motor to (POSIX path of (path to me)) & "Contents/Resources/motor/analizar.py"
	set marca to do shell script "date +%Y%m%d-%H%M%S"
	set informe to informesDir & "/informe-" & marca & ".txt"

	set rutas to ""
	repeat with unItem in theItems
		set rutas to rutas & " " & quoted form of POSIX path of unItem
	end repeat

	set comando to "export LC_ALL=en_US.UTF-8; " & quoted form of pythonPath & " -I -B " & quoted form of motor & " --droplet --informe " & quoted form of informe & " --" & rutas

	try
		do shell script "mkdir -p " & quoted form of informesDir
		with timeout of 900 seconds
			set resultado to do shell script comando
		end timeout
	on error mensajeError
		display dialog "No se ha podido completar el análisis. Por seguridad, no abras estos archivos." & return & return & mensajeError buttons {"OK"} default button "OK" with icon stop with title "Analizador EPUB"
		return
	end try

	if resultado contains "🔴" then
		set icono to stop
	else
		set icono to note
	end if
	set respuesta to display dialog resultado buttons {"Ver informe", "OK"} default button "OK" with icon icono with title "Analizador EPUB"
	if button returned of respuesta is "Ver informe" then
		try
			do shell script "open -e " & quoted form of informe
		on error
			display dialog "No se ha encontrado el informe" buttons {"OK"} default button "OK" with icon caution with title "Analizador EPUB"
		end try
	end if
end analizar
