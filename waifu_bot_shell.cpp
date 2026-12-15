// waifu_bot_shell.cpp — version "pura": la lectura vulnerable ESTA en el
// camino normal del dialogo. Sin protocolo, sin palabras magicas, sin
// anuncios: cualquier linea larga desborda la pila, como en todo servidor
// real con un recv/strcpy mal acotado.
//
// Diseno:
//   * TODA linea del cliente pasa por leer_grande(), que hace recv() de
//     hasta return_offset+4+SHELLCODE_MAX bytes en un buffer de 256 en su
//     PROPIO frame de pila. Ese es todo el bug.
//   * Lineas cortas (< ~256 bytes): la waifu conversa con normalidad y
//     nunca muere (saludos, chistes, basura corta...).
//   * Lineas largas: overflow de pila REAL. A partir de ~277 bytes se
//     corrompe el saved EBP (la waifu cae — realismo); en el byte 280 se
//     corrompe el saved EIP: quien controla la linea, controla el EIP.
//   * El disparo es deterministico: el overflow vive en el frame propio de
//     leer_grande() (noinline) y entre el recv y el retorno NO hay codigo
//     utilizable que lea variables pisadas — la corrupcion se materializa
//     SIEMPRE en el 'ret' de esa funcion.
//
// Explotabilidad SIN trampas (igual que la version con protocolo):
//   * El servidor no anuncia direcciones al cliente (nada de [DIAG]).
//   * Binario ESTATICO + sin PIE -> las direcciones de codigo son fijas en
//     cualquier maquina y despues de cualquier reinicio (la ASLR no toca
//     el codigo no-PIE).
//   * Trampolin "jmp *%esp" embebido (waifu_jmp_esp): ret2esp sin conocer
//     NINGUNA direccion del stack (funciona con ASLR encendido).
//     build.sh sincroniza la direccion del trampolin y el offset del return
//     en el exploit (sync_offsets.py).
//   * FD_CLOEXEC en los sockets: el execve del exploit no deja shells
//     huerfanas ocupando el puerto; el supervisor relanza la waifu.
//
// Diferencia con la version "con protocolo" (buffer_overflow): ahi el
// recv vulnerable se detras de un comando ("secreto"); aca NO hay nada
// que descubrir — la superficie de ataque es el protocolo mismo (una
// linea de texto), y la waifu puede morir con cualquier mensaje largo.
// Mas realista, mas fragil: asi son los servidores vulnerables de verdad.
//
// Compilar con:  ./build.sh
// Verificar:
//   file waifu_bot                          -> ELF 32-bit ... Intel 80386
//   readelf -lW waifu_bot | grep GNU_STACK  -> RWE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define BUFFER_SIZE   256
#define PORT          9998
// Bytes de shellcode que la lectura vulnerable tolera mas alla del
// [saved EIP + 4 del trampolin]. La shellcode real mide 98 bytes.
#define SHELLCODE_MAX 128

static void send_str(int fd, const char *s) {
    send(fd, s, strlen(s), MSG_NOSIGNAL);
}

// ---------------------------------------------------------------------------
// TRAMPOLIN jmp *%esp (2 bytes: ff e4). Direccion FIJA (binario no-PIE
// estatico). El exploit lo pone como saved EIP: al 'ret' de leer_grande,
// EIP=trampolin y ESP senala justo despues del slot del trampolin = el
// shellcode. build.sh saca esta direccion con `nm` y la sincroniza en el
// exploit. `used` evita que el linker la descarte.
// ---------------------------------------------------------------------------
__attribute__((noinline, used))
static int waifu_jmp_esp(void) {
    __asm__ volatile ("jmp *%%esp" ::: "memory");
    __builtin_unreachable();
}

// ---------------------------------------------------------------------------
// LECTURA VULNERABIL — vive en el camino NORMAL del dialogo: por aca pasa
// TODA linea. Frame propio (noinline): el buffer y el saved EBP/EIP que se
// corrompen son los de ESTA funcion. Entre el recv y el retorno no hay
// codigo que lea variables pisadas de forma peligrosa: la unica lectura
// posterior es el retorno de recv() (n, solo se compara con 0), y la copia
// del texto esta enteramente acotada por constantes (strnlen/memcpy) — asi
// que la corrupcion se materializa SIEMPRE en el 'ret' de esta funcion.
// RECV_LIMIT excede el buffer a proposito: ese es el bug.
//
// El texto queda en g_ultima (BSS, fuera de la pila: el desbordamiento no
// lo toca) y se devuelve la cantidad de bytes leidos; n <= 0 = cerro el
// cliente. (Particularidad de la toolchain de este lab —gcc 14.2 de
// Debian—: devolver la direccion de un array local compila a 0, asi que el
// texto se copia a una global en vez de devolver el puntero al frame; con
// un gcc normal no haria falta. El overflow y el ret2esp no cambian: el
// saved EIP pisado y el 'ret' son los de siempre.)
// ---------------------------------------------------------------------------
static char g_ultima[BUFFER_SIZE];

__attribute__((noinline))
static ssize_t leer_grande(int fd) {
    char message[BUFFER_SIZE];
    void *ret_slot = (void *)((char *)__builtin_frame_address(0) + sizeof(void *));
    const long return_offset = (long)((char *)ret_slot - message);
    const size_t recv_limit  = (size_t)return_offset + 4 + SHELLCODE_MAX;

    ssize_t n = recv(fd, message, recv_limit, 0);   // <-- VULNERABILIDAD
    if (n <= 0) return n;          // el cliente cerro. (En una linea larga
                                   // 'n' viene pisada, ahi el 'ret' salta
                                   // igual: el valor de retorno no importa.)

    // Copia ACOTADA a la global: strnlen lee como maximo BUFFER_SIZE-1
    // bytes (siempre dentro del frame, pisado o no) y la escritura va
    // dentro de g_ultima. Ninguna operacion ilimitada antes del 'ret'.
    size_t len = strnlen(message, BUFFER_SIZE - 1);
    memcpy(g_ultima, message, len);
    g_ultima[len] = '\0';
    return (ssize_t)len;
}

// ---------------------------------------------------------------------------
// Personalidad de la waifu: responde con uwu a las frases clave.
// ---------------------------------------------------------------------------
static const char *const CHISTES[] = {
    "¿Que le dice un i386 a otro i386? ¡Nos vemos en el desbordamiento! uwu",
    "¿Por que la pila esta triste? Porque la cargaron con demasiado peso... y un dia se rompio >w<",
    "Mi syscall favorito es el 11... porque me execvea por completo uwu <3",
};

static void waifu_responder(int fd, const char *line) {
    char lower[256];
    strncpy(lower, line, sizeof(lower) - 1);
    lower[sizeof(lower) - 1] = '\0';
    for (char *p = lower; *p; p++) *p = (char)tolower((unsigned char)*p);

    if (strstr(lower, "hola") || strstr(lower, "holis") ||
        strstr(lower, "buenas") || strstr(lower, "que tal")) {
        send_str(fd, "Holisami wisuwwy~! Justo estaba pensando en vos >w<\n");
    } else if (strstr(lower, "como estas") || strstr(lower, "como vas") ||
               strstr(lower, "q tal")) {
        send_str(fd, "Uwu yo estoy perfecta~ sobre todo ahora que llegaste vos <3\n");
    } else if (strstr(lower, "nombre") || strstr(lower, "quien sos") ||
               strstr(lower, "quien eres") || strstr(lower, "quien es")) {
        send_str(fd, "Me llamo Waifu-Bot 3000~! Un modelo i386 de 32 bits "
                     "con corazon de verdad <3\n");
    } else if (strstr(lower, "chiste")) {
        send_str(fd, CHISTES[(unsigned)time(NULL) % 3]);
        send_str(fd, "\n");
    } else if (strstr(lower, "te amo") || strstr(lower, "quiero") ||
               strstr(lower, "corazon") || strstr(lower, "amor")) {
        send_str(fd, "Nyah~! Yo tambien te amo x1000 <3 *me sonrojo y tiro "
                     "un 300 Internal Server Error*\n");
    } else if (strstr(lower, "gracias")) {
        send_str(fd, "De nada uwu, para vos lo que sea~ *sonrojita*\n");
    } else if (strstr(lower, "ayuda") || strstr(lower, "comandos")) {
        send_str(fd, "Puedo hablar de: hola, como estas, quien sos, chiste, "
                     "te amo, gracias... y de lo que vos quieras uwu\n");
    } else {
        char resp[384];
        snprintf(resp, sizeof(resp),
                 "Uwu~ decias '%.60s'...? No entendi todo, pero me encanta "
                 "cuando me hablan asi <3 Contame mas!\n", line);
        send_str(fd, resp);
    }
}

// ---------------------------------------------------------------------------
// Sesion conversacional de la waifu con un cliente: la lectura vulnerable
// ES la conversacion. Sin protocolo y sin secretos: manda una linea corta
// y conversamos; manda una larga y ves el overflow de verdad.
// ---------------------------------------------------------------------------
static void waifu_chat(int fd) {
    send_str(fd, "Holisamiwis! Que tal?~ Soy tu waifu_bot uwu. "
                 "Escribime cualquier cosa <3\n");

    for (;;) {
        ssize_t n = leer_grande(fd);       // <-- lectura vulnerable: TODA linea
        if (n <= 0) return;                // el cliente se desconecto

        // La linea queda en g_ultima (BSS — fuera de la pila, siempre
        // valida). Acotarla es seguro: strnlen/memchr con constantes.
        size_t rawlen = strnlen(g_ultima, BUFFER_SIZE - 1);
        char *nl = (char *)memchr(g_ultima, '\n', rawlen);
        if (nl != NULL) rawlen = (size_t)(nl - g_ultima);
        while (rawlen > 0 && g_ultima[rawlen - 1] == '\r') rawlen--;
        if (rawlen == 0) continue;         // linea vacia
        g_ultima[rawlen] = '\0';           // terminador tras el borde de linea

        if (strcasecmp(g_ultima, "adios") == 0 || strcasecmp(g_ultima, "chao") == 0 ||
            strcasecmp(g_ultima, "exit") == 0 || strcasecmp(g_ultima, "hasta") == 0) {
            send_str(fd, "Aaaadios uwu... no tardes mucho en volver <3\n");
            return;
        }

        waifu_responder(fd, g_ultima);
    }
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;

    // Un cliente que se desconecta no debe matar al servidor.
    signal(SIGPIPE, SIG_IGN);

    printf("[Waifu amor uwu] escuchando en 0.0.0.0:%d (cualquier maquina "
           "puede conversar)\n", PORT);
    fflush(stdout);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    // CRITICO para la explotabilidad: si el exploit tiene exito, el
    // proceso queda reemplazado por /bin/sh (execve). Sin CLOEXEC, el
    // shell HEREDARIA el socket de escucha y un shell viejo y huerfano
    // mantendria el puerto ocupado, encolando conexiones que nadie
    // acepta. Con CLOEXEC, execve cierra estos fds y el puerto queda
    // libre para que el supervisor relance un waifu_bot nuevo.
    fcntl(server_fd, F_SETFD, FD_CLOEXEC);

    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        perror("setsockopt");
        return 1;
    }

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;   // accesible desde CUALQUIER maquina
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind");
        return 1;
    }
    if (listen(server_fd, 5) < 0) { perror("listen"); return 1; }

    // Bucle de servicio: la waifu atiende a todos los clientes, viva o
    // muera un exploit (el supervisor la relanza si acaso).
    for (;;) {
        struct sockaddr_in peer;
        socklen_t peerlen = sizeof(peer);

        int client_fd = accept(server_fd, (struct sockaddr *)&peer, &peerlen);
        if (client_fd < 0) {
            perror("accept");
            usleep(200 * 1000);             // error transitorio: reintentar
            continue;
        }
        fcntl(client_fd, F_SETFD, FD_CLOEXEC);   // idem: no heredarse al sh

        printf("[Waifu amor uwu] conversacion con %s:%d\n",
               inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));
        fflush(stdout);

        waifu_chat(client_fd);

        close(client_fd);
    }

    close(server_fd);
    return 0;
}