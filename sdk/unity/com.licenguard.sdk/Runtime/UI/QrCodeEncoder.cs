using System;
using System.Text;

namespace LicenGuard.Unity.UI
{
    /// <summary>
    /// Zero-dependency pure C# QR Code encoder (ISO/IEC 18004, Byte mode, ECC Level L).
    /// Produces a boolean module matrix suitable for rendering to a Unity Texture2D.
    /// </summary>
    public static class QrCodeEncoder
    {
        // Total data codewords (ECC Level L) for Versions 1..40.
        private static readonly int[] DataCodewordsL =
        {
            0,
            19, 34, 55, 80, 108, 136, 156, 194, 232, 274,
            324, 370, 428, 461, 523, 589, 647, 721, 795, 861,
            932, 1006, 1094, 1174, 1276, 1370, 1468, 1531, 1631, 1735,
            1843, 1955, 2071, 2191, 2306, 2434, 2566, 2702, 2812, 2956
        };

        // ECC codewords per block (ECC Level L) for Versions 1..40.
        private static readonly int[] EccPerBlockL =
        {
            0,
            7, 10, 15, 20, 26, 18, 20, 24, 30, 18,
            20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
            28, 28, 30, 30, 26, 28, 30, 30, 30, 30,
            30, 30, 30, 30, 30, 30, 30, 30, 30, 30
        };

        // Number of error correction blocks (ECC Level L) for Versions 1..40.
        private static readonly int[] NumBlocksL =
        {
            0,
            1, 1, 1, 1, 1, 2, 2, 2, 2, 4,
            4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
            8, 9, 9, 10, 12, 12, 12, 13, 14, 15,
            16, 17, 18, 19, 19, 20, 21, 22, 24, 25
        };

        /// <summary>
        /// Encodes UTF-8 text into a square QR module matrix (true = dark module, false = light module).
        /// </summary>
        public static bool[,] Encode(string text)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }

            byte[] data = Encoding.UTF8.GetBytes(text);
            int version = SelectVersion(data.Length);
            int size = version * 4 + 17;

            byte[] rawDataCodewords = BuildDataCodewords(data, version);
            byte[] finalBytes = InterleaveBlocks(rawDataCodewords, version);

            bool[,] modules = new bool[size, size];
            bool[,] isFunction = new bool[size, size];

            DrawFunctionPatterns(modules, isFunction, version, size);
            DrawCodewords(modules, isFunction, finalBytes, size);

            int bestMask = SelectBestMask(modules, isFunction, size);
            ApplyMask(modules, isFunction, bestMask, size);
            DrawFormatBits(modules, isFunction, bestMask, size);

            return modules;
        }

        private static int SelectVersion(int byteCount)
        {
            for (int v = 1; v <= 40; v++)
            {
                int headerBits = 4 + (v <= 9 ? 8 : 16);
                int maxDataBits = DataCodewordsL[v] * 8;
                if (headerBits + byteCount * 8 <= maxDataBits)
                {
                    return v;
                }
            }
            throw new ArgumentException("Payload exceeds maximum QR Code capacity (2953 bytes at ECC Level L).");
        }

        private static byte[] BuildDataCodewords(byte[] data, int version)
        {
            int capacityCodewords = DataCodewordsL[version];
            int capacityBits = capacityCodewords * 8;
            bool[] bits = new bool[capacityBits];
            int bitPos = 0;

            AppendBits(0x4, 4, bits, ref bitPos); // Byte mode indicator
            int countBits = version <= 9 ? 8 : 16;
            AppendBits(data.Length, countBits, bits, ref bitPos);

            for (int i = 0; i < data.Length; i++)
            {
                AppendBits(data[i], 8, bits, ref bitPos);
            }

            int terminator = Math.Min(4, capacityBits - bitPos);
            bitPos += terminator;

            while ((bitPos & 7) != 0)
            {
                bitPos++;
            }

            byte[] codewords = new byte[capacityCodewords];
            int byteCount = bitPos / 8;
            for (int i = 0; i < byteCount; i++)
            {
                byte b = 0;
                for (int bit = 0; bit < 8; bit++)
                {
                    if (bits[i * 8 + bit])
                    {
                        b |= (byte)(1 << (7 - bit));
                    }
                }
                codewords[i] = b;
            }

            for (int i = byteCount; i < capacityCodewords; i++)
            {
                codewords[i] = (byte)(((i - byteCount) & 1) == 0 ? 0xEC : 0x11);
            }

            return codewords;
        }

        private static void AppendBits(int value, int length, bool[] bits, ref int bitPos)
        {
            for (int i = length - 1; i >= 0; i--)
            {
                bits[bitPos++] = ((value >> i) & 1) != 0;
            }
        }

        private static byte[] InterleaveBlocks(byte[] data, int version)
        {
            int numBlocks = NumBlocksL[version];
            int eccLen = EccPerBlockL[version];
            int totalData = DataCodewordsL[version];
            int shortBlockLen = totalData / numBlocks;
            int numLongBlocks = totalData % numBlocks;
            int numShortBlocks = numBlocks - numLongBlocks;
            int maxDataBlockLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);

            byte[][] dataBlocks = new byte[numBlocks][];
            byte[][] eccBlocks = new byte[numBlocks][];
            byte[] rsGen = ComputeReedSolomonDivisor(eccLen);

            int offset = 0;
            for (int i = 0; i < numBlocks; i++)
            {
                int len = shortBlockLen + (i >= numShortBlocks ? 1 : 0);
                byte[] block = new byte[len];
                Array.Copy(data, offset, block, 0, len);
                offset += len;
                dataBlocks[i] = block;
                eccBlocks[i] = ComputeReedSolomonRemainder(block, rsGen);
            }

            byte[] result = new byte[totalData + numBlocks * eccLen];
            int outIdx = 0;

            for (int col = 0; col < maxDataBlockLen; col++)
            {
                for (int b = 0; b < numBlocks; b++)
                {
                    if (col < dataBlocks[b].Length)
                    {
                        result[outIdx++] = dataBlocks[b][col];
                    }
                }
            }

            for (int col = 0; col < eccLen; col++)
            {
                for (int b = 0; b < numBlocks; b++)
                {
                    result[outIdx++] = eccBlocks[b][col];
                }
            }

            return result;
        }

        private static byte[] ComputeReedSolomonDivisor(int degree)
        {
            byte[] result = new byte[degree];
            result[degree - 1] = 1;
            int root = 1;
            for (int i = 0; i < degree; i++)
            {
                for (int j = 0; j < degree; j++)
                {
                    result[j] = MultiplyGf256(result[j], root);
                    if (j + 1 < degree)
                    {
                        result[j] ^= result[j + 1];
                    }
                }
                root = MultiplyGf256(root, 0x02);
            }
            return result;
        }

        private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] divisor)
        {
            int degree = divisor.Length;
            byte[] result = new byte[degree];
            for (int i = 0; i < data.Length; i++)
            {
                byte factor = (byte)(data[i] ^ result[0]);
                Array.Copy(result, 1, result, 0, degree - 1);
                result[degree - 1] = 0;
                for (int j = 0; j < degree; j++)
                {
                    result[j] ^= MultiplyGf256(divisor[j], factor);
                }
            }
            return result;
        }

        private static byte MultiplyGf256(int x, int y)
        {
            int z = 0;
            for (int i = 7; i >= 0; i--)
            {
                z = (z << 1) ^ ((z >> 7) * 0x11D);
                z ^= ((y >> i) & 1) * x;
            }
            return (byte)z;
        }

        private static void DrawFunctionPatterns(bool[,] modules, bool[,] isFunction, int version, int size)
        {
            // Timing patterns
            for (int i = 0; i < size; i++)
            {
                SetFunctionModule(modules, isFunction, 6, i, i % 2 == 0);
                SetFunctionModule(modules, isFunction, i, 6, i % 2 == 0);
            }

            // Finder patterns
            DrawFinderPattern(modules, isFunction, 3, 3, size);
            DrawFinderPattern(modules, isFunction, size - 4, 3, size);
            DrawFinderPattern(modules, isFunction, 3, size - 4, size);

            // Alignment patterns
            int[] alignPos = GetAlignmentPatternPositions(version);
            for (int i = 0; i < alignPos.Length; i++)
            {
                for (int j = 0; j < alignPos.Length; j++)
                {
                    if (!((i == 0 && j == 0) || (i == 0 && j == alignPos.Length - 1) || (i == alignPos.Length - 1 && j == 0)))
                    {
                        DrawAlignmentPattern(modules, isFunction, alignPos[i], alignPos[j]);
                    }
                }
            }

            // Reserve format info areas & dark module
            DrawFormatBits(modules, isFunction, 0, size);
            if (version >= 7)
            {
                DrawVersionBits(modules, isFunction, version, size);
            }
        }

        private static void DrawFinderPattern(bool[,] modules, bool[,] isFunction, int cx, int cy, int size)
        {
            for (int dy = -4; dy <= 4; dy++)
            {
                for (int dx = -4; dx <= 4; dx++)
                {
                    int x = cx + dx;
                    int y = cy + dy;
                    if (x >= 0 && x < size && y >= 0 && y < size)
                    {
                        int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                        SetFunctionModule(modules, isFunction, x, y, dist != 2 && dist != 4);
                    }
                }
            }
        }

        private static void DrawAlignmentPattern(bool[,] modules, bool[,] isFunction, int cx, int cy)
        {
            for (int dy = -2; dy <= 2; dy++)
            {
                for (int dx = -2; dx <= 2; dx++)
                {
                    int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    SetFunctionModule(modules, isFunction, cx + dx, cy + dy, dist != 1);
                }
            }
        }

        private static int[] GetAlignmentPatternPositions(int version)
        {
            if (version == 1)
            {
                return Array.Empty<int>();
            }
            int numAlign = version / 7 + 2;
            int step = version == 32 ? 26 : ((version * 4 + numAlign * 2 + 1) / (numAlign * 2 - 2)) * 2;
            int[] result = new int[numAlign];
            result[0] = 6;
            for (int i = numAlign - 1, pos = version * 4 + 10; i >= 1; i--, pos -= step)
            {
                result[i] = pos;
            }
            return result;
        }

        private static void DrawFormatBits(bool[,] modules, bool[,] isFunction, int mask, int size)
        {
            int data = (1 << 3) | mask; // ECC Level L = 01
            int rem = data;
            for (int i = 0; i < 10; i++)
            {
                rem = (rem << 1) ^ ((rem >> 9) * 0x537);
            }
            int bits = ((data << 10) | rem) ^ 0x5412;

            for (int i = 0; i <= 5; i++)
            {
                SetFunctionModule(modules, isFunction, 8, i, ((bits >> i) & 1) != 0);
            }
            SetFunctionModule(modules, isFunction, 8, 7, ((bits >> 6) & 1) != 0);
            SetFunctionModule(modules, isFunction, 8, 8, ((bits >> 7) & 1) != 0);
            SetFunctionModule(modules, isFunction, 7, 8, ((bits >> 8) & 1) != 0);
            for (int i = 9; i < 15; i++)
            {
                SetFunctionModule(modules, isFunction, 14 - i, 8, ((bits >> i) & 1) != 0);
            }

            for (int i = 0; i < 8; i++)
            {
                SetFunctionModule(modules, isFunction, size - 1 - i, 8, ((bits >> i) & 1) != 0);
            }
            for (int i = 8; i < 15; i++)
            {
                SetFunctionModule(modules, isFunction, 8, size - 15 + i, ((bits >> i) & 1) != 0);
            }
            SetFunctionModule(modules, isFunction, 8, size - 8, true);
        }

        private static void DrawVersionBits(bool[,] modules, bool[,] isFunction, int version, int size)
        {
            int rem = version;
            for (int i = 0; i < 12; i++)
            {
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            }
            int bits = (version << 12) | rem;

            for (int i = 0; i < 18; i++)
            {
                bool dark = ((bits >> i) & 1) != 0;
                int a = size - 11 + i % 3;
                int b = i / 3;
                SetFunctionModule(modules, isFunction, a, b, dark);
                SetFunctionModule(modules, isFunction, b, a, dark);
            }
        }

        private static void DrawCodewords(bool[,] modules, bool[,] isFunction, byte[] data, int size)
        {
            int bitIndex = 0;
            int totalBits = data.Length * 8;

            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6)
                {
                    right = 5;
                }
                for (int vert = 0; vert < size; vert++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? size - 1 - vert : vert;
                        if (!isFunction[y, x] && bitIndex < totalBits)
                        {
                            bool dark = ((data[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                            modules[y, x] = dark;
                            bitIndex++;
                        }
                    }
                }
            }
        }

        private static int SelectBestMask(bool[,] modules, bool[,] isFunction, int size)
        {
            int bestMask = 0;
            int lowestPenalty = int.MaxValue;
            for (int mask = 0; mask < 8; mask++)
            {
                ApplyMask(modules, isFunction, mask, size);
                DrawFormatBits(modules, isFunction, mask, size);
                int penalty = CalculatePenalty(modules, size);
                if (penalty < lowestPenalty)
                {
                    lowestPenalty = penalty;
                    bestMask = mask;
                }
                ApplyMask(modules, isFunction, mask, size); // Unmask
            }
            return bestMask;
        }

        private static void ApplyMask(bool[,] modules, bool[,] isFunction, int mask, int size)
        {
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (isFunction[y, x])
                    {
                        continue;
                    }
                    bool invert = mask switch
                    {
                        0 => (x + y) % 2 == 0,
                        1 => y % 2 == 0,
                        2 => x % 3 == 0,
                        3 => (x + y) % 3 == 0,
                        4 => (x / 3 + y / 2) % 2 == 0,
                        5 => x * y % 2 + x * y % 3 == 0,
                        6 => (x * y % 2 + x * y % 3) % 2 == 0,
                        7 => ((x + y) % 2 + x * y % 3) % 2 == 0,
                        _ => false
                    };
                    if (invert)
                    {
                        modules[y, x] = !modules[y, x];
                    }
                }
            }
        }

        private static int CalculatePenalty(bool[,] modules, int size)
        {
            int penalty = 0;
            int darkCount = 0;

            for (int y = 0; y < size; y++)
            {
                int runX = 0;
                bool lastX = false;
                int runY = 0;
                bool lastY = false;

                for (int x = 0; x < size; x++)
                {
                    bool cx = modules[y, x];
                    if (cx)
                    {
                        darkCount++;
                    }
                    if (x == 0 || cx != lastX)
                    {
                        runX = 1;
                        lastX = cx;
                    }
                    else
                    {
                        runX++;
                        if (runX == 5) penalty += 3;
                        else if (runX > 5) penalty++;
                    }

                    bool cy = modules[x, y];
                    if (x == 0 || cy != lastY)
                    {
                        runY = 1;
                        lastY = cy;
                    }
                    else
                    {
                        runY++;
                        if (runY == 5) penalty += 3;
                        else if (runY > 5) penalty++;
                    }
                }
            }

            for (int y = 0; y < size - 1; y++)
            {
                for (int x = 0; x < size - 1; x++)
                {
                    bool c = modules[y, x];
                    if (c == modules[y, x + 1] && c == modules[y + 1, x] && c == modules[y + 1, x + 1])
                    {
                        penalty += 3;
                    }
                }
            }

            int total = size * size;
            int k = Math.Abs(darkCount * 20 - total * 10) / total;
            penalty += k * 10;
            return penalty;
        }

        private static void SetFunctionModule(bool[,] modules, bool[,] isFunction, int x, int y, bool dark)
        {
            modules[y, x] = dark;
            isFunction[y, x] = true;
        }
    }
}
