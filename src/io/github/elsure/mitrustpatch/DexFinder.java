package io.github.elsure.mitrustpatch;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java DEX scanner that locates obfuscated MiTrustService evaluator classes
 * by method signature and string constant references without external native libraries.
 */
public final class DexFinder {

    public static final class MethodTarget {
        public final String className;
        public final String methodName;

        public MethodTarget(String className, String methodName) {
            this.className = className;
            this.methodName = methodName;
        }
    }

    private DexFinder() {}

    public static List<MethodTarget> findEvaluatorMethods(String apkPath) {
        List<MethodTarget> results = new ArrayList<>();
        if (apkPath == null || apkPath.isEmpty()) {
            return results;
        }
        try (ZipFile zip = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    byte[] dex = readAll(zip.getInputStream(entry));
                    scanDex(dex, results);
                }
            }
        } catch (Throwable t) {
            HookInit.log("DexFinder error: " + t);
        }
        return results;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (InputStream is = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static void scanDex(byte[] dex, List<MethodTarget> results) {
        if (dex.length < 0x70 || dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') {
            return;
        }

        int stringIdsSize = readInt(dex, 0x38);
        int stringIdsOff = readInt(dex, 0x3c);
        int typeIdsSize = readInt(dex, 0x40);
        int typeIdsOff = readInt(dex, 0x44);
        int protoIdsSize = readInt(dex, 0x48);
        int protoIdsOff = readInt(dex, 0x4c);
        int methodIdsSize = readInt(dex, 0x58);
        int methodIdsOff = readInt(dex, 0x5c);
        int classDefsSize = readInt(dex, 0x60);
        int classDefsOff = readInt(dex, 0x64);

        int unlockL1StrIdx = findStringIndex(dex, stringIdsSize, stringIdsOff, "unlock_l1");
        int unlockL2StrIdx = findStringIndex(dex, stringIdsSize, stringIdsOff, "unlock_l2");
        if (unlockL1StrIdx < 0 || unlockL2StrIdx < 0) {
            return;
        }

        int strTypeIdx = findTypeIndex(dex, stringIdsSize, stringIdsOff, typeIdsSize, typeIdsOff, "Ljava/lang/String;");
        int boolTypeIdx = findTypeIndex(dex, stringIdsSize, stringIdsOff, typeIdsSize, typeIdsOff, "Z");
        int intTypeIdx = findTypeIndex(dex, stringIdsSize, stringIdsOff, typeIdsSize, typeIdsOff, "I");
        if (strTypeIdx < 0 || boolTypeIdx < 0 || intTypeIdx < 0) {
            return;
        }

        // Find all proto_ids matching (*, String, boolean) -> int
        Set<Integer> matchingProtos = new HashSet<>();
        for (int i = 0; i < protoIdsSize; i++) {
            int off = protoIdsOff + i * 12;
            int retTypeIdx = readInt(dex, off + 4);
            int paramsOff = readInt(dex, off + 8);
            if (retTypeIdx != intTypeIdx || paramsOff == 0) {
                continue;
            }
            int paramCount = readInt(dex, paramsOff);
            if (paramCount == 3) {
                int p1 = readUShort(dex, paramsOff + 4 + 2);
                int p2 = readUShort(dex, paramsOff + 4 + 4);
                if (p1 == strTypeIdx && p2 == boolTypeIdx) {
                    matchingProtos.add(i);
                }
            }
        }
        if (matchingProtos.isEmpty()) {
            return;
        }

        for (int i = 0; i < classDefsSize; i++) {
            int defOff = classDefsOff + i * 32;
            int classIdx = readInt(dex, defOff);
            int classDataOff = readInt(dex, defOff + 24);
            if (classDataOff == 0) {
                continue;
            }

            int[] pos = new int[] { classDataOff };
            int staticFields = readUleb128(dex, pos);
            int instanceFields = readUleb128(dex, pos);
            int directMethods = readUleb128(dex, pos);
            int virtualMethods = readUleb128(dex, pos);

            for (int f = 0; f < staticFields + instanceFields; f++) {
                readUleb128(dex, pos);
                readUleb128(dex, pos);
            }

            String className = null;
            for (int mList = 0; mList < 2; mList++) {
                int count = (mList == 0) ? directMethods : virtualMethods;
                int methodIdx = 0;
                for (int m = 0; m < count; m++) {
                    methodIdx += readUleb128(dex, pos);
                    readUleb128(dex, pos); // accessFlags
                    int codeOff = readUleb128(dex, pos);
                    if (codeOff == 0 || methodIdx >= methodIdsSize) {
                        continue;
                    }
                    int mOff = methodIdsOff + methodIdx * 8;
                    int protoIdx = readUShort(dex, mOff + 2);
                    if (!matchingProtos.contains(protoIdx)) {
                        continue;
                    }
                    if (codeContainsStrings(dex, codeOff, unlockL1StrIdx, unlockL2StrIdx)) {
                        if (className == null) {
                            className = descriptorToClassName(getTypeDescriptor(dex, stringIdsOff, typeIdsOff, classIdx));
                        }
                        int nameIdx = readInt(dex, mOff + 4);
                        String methodName = getString(dex, stringIdsOff, nameIdx);
                        results.add(new MethodTarget(className, methodName));
                    }
                }
            }
        }
    }

    private static boolean codeContainsStrings(byte[] dex, int codeOff, int strIdx1, int strIdx2) {
        int insnsSize = readInt(dex, codeOff + 12);
        int insnsOff = codeOff + 16;
        if (insnsSize <= 0 || insnsOff + insnsSize * 2 > dex.length) {
            return false;
        }
        boolean found1 = false;
        boolean found2 = false;
        for (int i = 0; i < insnsSize - 1; i++) {
            int unit = readUShort(dex, insnsOff + i * 2);
            int opcode = unit & 0xFF;
            if (opcode == 0x1a) { // const-string
                int idx = readUShort(dex, insnsOff + (i + 1) * 2);
                if (idx == strIdx1) found1 = true;
                if (idx == strIdx2) found2 = true;
                if (found1 && found2) return true;
            } else if (opcode == 0x1b && i + 2 < insnsSize) { // const-string/jumbo
                int idx = readInt(dex, insnsOff + (i + 1) * 2);
                if (idx == strIdx1) found1 = true;
                if (idx == strIdx2) found2 = true;
                if (found1 && found2) return true;
            }
        }
        return false;
    }

    private static int findStringIndex(byte[] dex, int size, int off, String target) {
        int low = 0;
        int high = size - 1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            String s = getString(dex, off, mid);
            int cmp = s.compareTo(target);
            if (cmp < 0) {
                low = mid + 1;
            } else if (cmp > 0) {
                high = mid - 1;
            } else {
                return mid;
            }
        }
        return -1;
    }

    private static int findTypeIndex(byte[] dex, int strSize, int strOff, int typeSize, int typeOff, String descriptor) {
        int strIdx = findStringIndex(dex, strSize, strOff, descriptor);
        if (strIdx < 0) {
            return -1;
        }
        int low = 0;
        int high = typeSize - 1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            int idx = readInt(dex, typeOff + mid * 4);
            if (idx < strIdx) {
                low = mid + 1;
            } else if (idx > strIdx) {
                high = mid - 1;
            } else {
                return mid;
            }
        }
        return -1;
    }

    private static String getTypeDescriptor(byte[] dex, int strOff, int typeOff, int typeIdx) {
        int strIdx = readInt(dex, typeOff + typeIdx * 4);
        return getString(dex, strOff, strIdx);
    }

    private static String getString(byte[] dex, int strIdsOff, int idx) {
        int dataOff = readInt(dex, strIdsOff + idx * 4);
        int[] pos = new int[] { dataOff };
        readUleb128(dex, pos); // skip utf16 length
        int start = pos[0];
        int end = start;
        while (end < dex.length && dex[end] != 0) {
            end++;
        }
        return new String(dex, start, end - start, StandardCharsets.UTF_8);
    }

    private static String descriptorToClassName(String desc) {
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length() - 1).replace('/', '.');
        }
        return desc;
    }

    private static int readInt(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static int readUShort(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readUleb128(byte[] b, int[] pos) {
        int result = 0;
        int shift = 0;
        while (true) {
            int cur = b[pos[0]++] & 0xFF;
            result |= (cur & 0x7F) << shift;
            if ((cur & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
    }
}
