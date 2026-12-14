// Satochip test lane: a jCardSim server with power control.
//
// A drop-in replacement for io.cryptoadvance.jcsimcli.JcSimCli (MIT License,
// Copyright (c) 2020 cryptoadvance): same command line (-p, -a, -c, -u) and
// the same raw binary APDU stream, so a bridge written for JcSimCli can drive
// it unchanged. On top of that it takes a control port (-C) that accepts one
// line command per connection:
//
//   ping    answers "OK pong"
//   power   a power cycle: CLEAR_ON_RESET transient memory is zeroed and the
//           applet is deselected. Applet instances and persistent state stay,
//           which is what a card keeps across a removal and reinsertion.
//
// A factory-fresh applet needs a new JVM: deleting and installing the applet
// in a running one throws SystemException (jcardsim). vicc.py does that for
// its "fresh" command.
//
// Unlike JcSimCli a failing APDU does not end the process: the client gets
// 6F00 and the card state survives.
//
// Build: javac -cp simulator.jar -d out PowerSimCli.java

package satochip.sim;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import javacard.framework.AID;
import javacard.framework.Applet;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class PowerSimCli {

    private static final byte[] SW_UNKNOWN = {(byte) 0x6F, (byte) 0x00};
    private static final byte[] APDU_BUFFER = new byte[4096];

    private static CardSimulator simulator;

    private PowerSimCli() {
    }

    public static void main(String[] args) throws Exception {
        String aid = null;
        String applet = null;
        String url = null;
        int port = -1;
        int controlPort = 0;
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            boolean hasValue = i + 1 < args.length;
            if ("-h".equals(arg) || "--help".equals(arg)) {
                System.out.println("usage: PowerSimCli -p <apdu-port> -a <applet-aid> -c <applet-class> -u <applet-url> [-C <control-port>]");
                return;
            } else if (hasValue && ("-p".equals(arg) || "--port".equals(arg))) {
                port = Integer.parseInt(args[++i]);
            } else if (hasValue && ("-a".equals(arg) || "--applet-aid".equals(arg))) {
                aid = args[++i];
            } else if (hasValue && ("-c".equals(arg) || "--applet-class".equals(arg))) {
                applet = args[++i];
            } else if (hasValue && ("-u".equals(arg) || "--applet-url".equals(arg))) {
                url = args[++i];
            } else if (hasValue && ("-C".equals(arg) || "--control-port".equals(arg))) {
                controlPort = Integer.parseInt(args[++i]);
            } else if ("-x".equals(arg) || "--hex".equals(arg)) {
                // accepted for command line compatibility, the stream is binary
            } else {
                System.err.println("unknown option: " + arg);
                System.exit(2);
            }
        }
        if (port < 0 || aid == null || applet == null || url == null) {
            System.err.println("missing option: -p, -a, -c and -u are required");
            System.exit(2);
        }
        installApplet(aid, applet, url);
        if (controlPort > 0) {
            serveControl(controlPort);
        }
        serveApdus(port);
    }

    private static void installApplet(String aid, String applet, String url) throws Exception {
        simulator = new CardSimulator();
        AID appletAid = AIDUtil.create(aid);
        ClassLoader loader = new URLClassLoader(new URL[] {URI.create(url).toURL()});
        Class<? extends Applet> appletClass = loader.loadClass(applet).asSubclass(Applet.class);
        simulator.installApplet(appletAid, appletClass);
        simulator.selectApplet(appletAid);
        System.out.println("powersim: applet " + applet + " installed and selected");
    }

    private static void serveApdus(int port) throws IOException {
        try (ServerSocket server = new ServerSocket(port);
             Socket client = server.accept();
             InputStream rawIn = client.getInputStream();
             BufferedOutputStream out = new BufferedOutputStream(client.getOutputStream())) {
            InputStream in = new BufferedInputStream(rawIn);
            System.out.println("powersim: apdu client connected on port " + port);
            byte[] command;
            byte[] answer;
            while ((command = readApdu(in)) != null) {
                try {
                    synchronized (simulator) {
                        answer = simulator.transmitCommand(command);
                    }
                } catch (RuntimeException e) {
                    System.err.println("powersim: APDU " + hex(command) + " failed: " + e);
                    answer = SW_UNKNOWN;
                }
                out.write(answer);
                out.flush();
            }
            System.out.println("powersim: apdu client disconnected");
        }
    }

    /** Reads one command APDU; null at end of stream. */
    private static byte[] readApdu(InputStream in) throws IOException {
        int count = in.read(APDU_BUFFER);
        if (count < 0) {
            return null;
        }
        int length = count;
        while (true) {
            int total = apduLength(APDU_BUFFER, length, in.available() > 0);
            if (total >= 0 && length >= total) {
                return Arrays.copyOf(APDU_BUFFER, total);
            }
            int wanted = total > 0 ? total - length : 1;
            count = in.read(APDU_BUFFER, length, Math.min(wanted, APDU_BUFFER.length - length));
            if (count < 0) {
                return null;
            }
            length += count;
        }
    }

    /**
     * Total length in bytes of the command APDU that starts with {@code length} bytes of
     * {@code apdu}, or -1 when more bytes are needed. {@code moreAvailable} says whether
     * more bytes have already arrived, which is the only way to tell a case 2 short APDU
     * (Le only) from a case 1 APDU without Le, and case 3 from case 4.
     */
    static int apduLength(byte[] apdu, int length, boolean moreAvailable) {
        if (length < 4) {
            return -1;
        }
        if (length == 4) {
            return moreAvailable ? -1 : 4;
        }
        int lc = apdu[4] & 0xFF;
        if (lc == 0) {
            if (length < 6) {
                return moreAvailable ? -1 : 5;
            }
            return 6;
        }
        int body = 5 + lc;
        if (length < body) {
            return -1;
        }
        if (length == body) {
            return moreAvailable ? -1 : body;
        }
        return body + 1;
    }

    private static void serveControl(int port) {
        Thread thread = new Thread(() -> {
            try (ServerSocket server = new ServerSocket(port)) {
                System.out.println("powersim: control port " + port);
                while (true) {
                    try (Socket client = server.accept();
                         BufferedReader in = new BufferedReader(new InputStreamReader(
                                 client.getInputStream(), StandardCharsets.US_ASCII));
                         PrintWriter out = new PrintWriter(new OutputStreamWriter(
                                 client.getOutputStream(), StandardCharsets.US_ASCII))) {
                        String command = in.readLine();
                        String reply;
                        try {
                            synchronized (simulator) {
                                reply = execute(command == null ? "" : command.trim());
                            }
                        } catch (RuntimeException e) {
                            reply = "ERR " + e;
                        }
                        out.print(reply + "\n");
                        out.flush();
                    } catch (IOException e) {
                        System.err.println("powersim: control connection failed: " + e);
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }, "power-control");
        thread.setDaemon(true);
        thread.start();
    }

    private static String execute(String command) {
        switch (command) {
            case "ping":
                return "OK pong";
            case "power":
                simulator.reset();
                System.out.println("powersim: power cycle (transient memory cleared, applet kept)");
                return "OK power-cycled";
            default:
                return "ERR unknown command";
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            builder.append(String.format("%02X", b));
        }
        return builder.toString();
    }
}
