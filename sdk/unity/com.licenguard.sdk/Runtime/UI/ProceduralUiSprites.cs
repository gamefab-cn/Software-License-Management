#if UNITY_2020_1_OR_NEWER
using UnityEngine;

namespace LicenGuard.Unity.UI
{
    /// <summary>
    /// Generates anti-aliased procedural 9-slice rounded sprites and simple vector-like icons
    /// so the UGUI activation panel has crisp borders, rounded corners, and pill badges
    /// across all Unity versions without external texture assets.
    /// </summary>
    internal static class ProceduralUiSprites
    {
        public static Sprite CreateRoundedRect(int size, float radius, Color fill, Color border, float borderWidth = 1f)
        {
            var tex = new Texture2D(size, size, TextureFormat.RGBA32, false)
            {
                filterMode = FilterMode.Bilinear,
                wrapMode = TextureWrapMode.Clamp
            };

            Color[] pixels = new Color[size * size];
            float half = size * 0.5f;
            float r = Mathf.Clamp(radius, 0f, half - 1f);
            float innerHalf = half - r;

            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    float px = Mathf.Abs(x + 0.5f - half) - innerHalf;
                    float py = Mathf.Abs(y + 0.5f - half) - innerHalf;
                    float outsideDist = Mathf.Sqrt(Mathf.Max(px, 0f) * Mathf.Max(px, 0f) + Mathf.Max(py, 0f) * Mathf.Max(py, 0f));
                    float insideDist = Mathf.Min(Mathf.Max(px, py), 0f);
                    float sdf = outsideDist + insideDist - r; // <= 0 inside shape

                    float outerAlpha = Mathf.Clamp01(0.5f - sdf);
                    if (outerAlpha <= 0.001f)
                    {
                        pixels[y * size + x] = Color.clear;
                        continue;
                    }

                    if (borderWidth > 0f && border.a > 0f)
                    {
                        float innerSdf = sdf + borderWidth;
                        float fillFactor = Mathf.Clamp01(0.5f - innerSdf);
                        Color c = Color.Lerp(border, fill, fillFactor);
                        c.a *= outerAlpha;
                        pixels[y * size + x] = c;
                    }
                    else
                    {
                        Color c = fill;
                        c.a *= outerAlpha;
                        pixels[y * size + x] = c;
                    }
                }
            }

            tex.SetPixels(pixels);
            tex.Apply(false, false);

            int b = Mathf.CeilToInt(r + borderWidth + 1f);
            b = Mathf.Min(b, size / 2 - 1);
            return Sprite.Create(
                tex,
                new Rect(0, 0, size, size),
                new Vector2(0.5f, 0.5f),
                100f,
                0,
                SpriteMeshType.FullRect,
                new Vector4(b, b, b, b));
        }

        public static Sprite CreateCircle(int size, Color color)
        {
            var tex = new Texture2D(size, size, TextureFormat.RGBA32, false)
            {
                filterMode = FilterMode.Bilinear,
                wrapMode = TextureWrapMode.Clamp
            };
            Color[] pixels = new Color[size * size];
            float half = size * 0.5f;
            float r = half - 1f;

            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    float dx = x + 0.5f - half;
                    float dy = y + 0.5f - half;
                    float dist = Mathf.Sqrt(dx * dx + dy * dy) - r;
                    float a = Mathf.Clamp01(0.5f - dist);
                    Color c = color;
                    c.a *= a;
                    pixels[y * size + x] = c;
                }
            }

            tex.SetPixels(pixels);
            tex.Apply(false, false);
            return Sprite.Create(tex, new Rect(0, 0, size, size), new Vector2(0.5f, 0.5f), 100f);
        }

        public static Sprite CreateShieldIcon(int size, Color strokeColor, Color bgTint)
        {
            var tex = new Texture2D(size, size, TextureFormat.RGBA32, false)
            {
                filterMode = FilterMode.Bilinear,
                wrapMode = TextureWrapMode.Clamp
            };
            Color[] pixels = new Color[size * size];
            float half = size * 0.5f;

            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    // Normalized coordinates: nx in [-1, 1], ny in [-1, 1] (top is +1)
                    float nx = (x + 0.5f - half) / (half * 0.82f);
                    float ny = (y + 0.5f - half) / (half * 0.88f);
                    float ax = Mathf.Abs(nx);

                    // Shield silhouette: flat/slightly arched top, vertical sides, curved taper to bottom point
                    float topEdge = ny - (0.92f - 0.12f * ax * ax);
                    float sideWidth = ny > -0.05f ? 0.85f : Mathf.Lerp(0.0f, 0.85f, Mathf.Clamp01((ny + 0.98f) / 0.93f));
                    // Smooth curved bottom
                    float curveWidth = 0.85f * Mathf.Sqrt(Mathf.Clamp01((ny + 0.98f) / 1.05f));
                    float width = ny > 0.05f ? 0.85f : curveWidth;
                    float sideEdge = ax - width;
                    float bottomEdge = -0.98f - ny;

                    float sdf = Mathf.Max(topEdge, Mathf.Max(sideEdge, bottomEdge));
                    float pxScale = half * 0.82f;
                    float distPx = sdf * pxScale;

                    float outerA = Mathf.Clamp01(0.5f - distPx);
                    if (outerA <= 0.001f)
                    {
                        pixels[y * size + x] = Color.clear;
                        continue;
                    }

                    float innerA = Mathf.Clamp01(0.5f - (distPx + 2.4f));
                    Color c = Color.Lerp(strokeColor, bgTint, innerA);
                    c.a *= outerA;
                    pixels[y * size + x] = c;
                }
            }

            tex.SetPixels(pixels);
            tex.Apply(false, false);
            return Sprite.Create(tex, new Rect(0, 0, size, size), new Vector2(0.5f, 0.5f), 100f);
        }
    }
}
#endif
