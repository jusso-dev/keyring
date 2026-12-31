#include <metal_stdlib>
using namespace metal;

float2 rotate(float2 p, float angle) {
    float2 v = float2(cos(angle), sin(angle));
    return float2(dot(p, float2(v.x, -v.y)), dot(p, v.yx));
}

float segment(float2 p, float2 a, float2 b) {
    float2 d = b - a;
    return length(p - a - d * saturate(dot(p - a, d) / dot(d, d)));
}

// The open ring, key bow and two teeth follow the proportions of static/logo.svg.
float2 mark(float3 p) {
    float2 q = rotate(p.xy, -M_PI_F / 4);
    q.y = abs(q.y);
    float rim = q.y < .514 * q.x ? length(q - float2(.64, .329)) : abs(length(q) - .72);
    q = rotate(p.xy, -M_PI_F / 4);
    float key = min(abs(length(q) - .293), segment(q, float2(.29, 0), float2(1.37, 0)));
    key = min(key, segment(q, float2(.88, 0), float2(.88, .28)));
    key = min(key, segment(q, float2(1.21, 0), float2(1.21, .22)));
    float2 d = float2(min(rim, key) - .095, abs(p.z) - .103) + .034;
    float dist = length(max(d, 0.)) + min(max(d.x, d.y), 0.) - .034;
    return float2(dist, rim < key);
}

float3 normalAt(float3 p) {
    float2 e = float2(.0008, 0);
    return normalize(float3(mark(p + e.xyy).x - mark(p - e.xyy).x,
                            mark(p + e.yxy).x - mark(p - e.yxy).x,
                            mark(p + e.yyx).x - mark(p - e.yyx).x));
}

float3 orient(float3 p, float3 a) {
    p.xy = rotate(p.xy, a.z);
    p.xz = rotate(p.xz, a.x);
    p.yz = rotate(p.yz, a.y);
    return p;
}

float3 metalLight(float3 p, float3 ray, float material, float clock) {
    float3 n = normalAt(p);
    float3 r = reflect(ray, n);
    float fresnel = pow(1. - saturate(-dot(n, ray)), 3.);
    // Broad softboxes, narrow grazing highlights and a moving blue strip light.
    float a = r.y + .42 * r.x + .33 * p.x + .21 * p.y + .17 * sin(clock * 1.65);
    float b = r.x - .5 * r.z + p.y * .34 + .48 * cos(clock * .89);
    float box = .75 * smoothstep(-.34, .36, -a) + .24 * smoothstep(.12, .15, -a);
    float strip = exp(-abs(b + .18) * 8.) + .72 * exp(-abs(a - .52) * 18.);
    float3 tint = mix(float3(.92, .96, 1.), float3(.12, .68, 1.), material);
    float3 col = tint * (.26 + .83 * box) + float3(.04, .12, .24);
    col *= .53 + .47 * abs(n.z);
    col += float3(.21, .43, 1.) * (.7 - .7 * n.z) * .51;
    col += float3(.68, .89, 1.) * (strip + .68 * fresnel);
    // Compress the bright reflections without clipping the bevels to white.
    return min(col, .72) + .28 * (1. - exp(-max(col - .72, 0.) / .33));
}

kernel void studio(texture2d<float, access::write> out [[texture(0)]],
                   constant float4 *params [[buffer(0)]], uint2 pixel [[thread_position_in_grid]]) {
    float2 xy = float2(pixel) + .5;
    float4 pose = params[0], light = params[1], stage = params[2];
    float t = pose.w;
    float2 uv = (xy - stage.xy) / 1080.;
    uv = rotate(uv, .11 * sin(t * .32));
    uv.x *= .84;
    float radius = length(uv);
    float ang = atan2(uv.y, uv.x);
    float flare = .5 + .5 * cos(ang * 3. + t * .58 + radius * 2.6);
    float intensity = exp(-radius * radius * 2.8);
    float3 col = float3(.012, .027, .065);
    col += stage.z * (float3(.025, .135, .47) * intensity
          + float3(.011, .112, .46) * exp(-abs(radius - .47) * 6.) * (.26 + flare));
    // Fine grooves catch the moving light at the edge of the set.
    float ridge = fract(81. * radius - .35 * t);
    float shimmer = pow(flare, 4.) * exp(-abs(radius - .54) * 5.);
    col += stage.z * float3(.10, .32, .56) * shimmer * (.19 * ridge + .32 * pow(ridge, 9.));
    if (pose.z > 0) {
        float2 screen = (xy - pose.xy) / pose.z;
        if (length(screen) < 1.55) {
            float3 eye = orient(float3(0, 0, 5.), light.xyz);
            float3 sum = 0;
            for (int sample = 0; sample < 4; ++sample) {
                float2 offset = (float2(sample & 1, sample >> 1) - .5) * .5;
                float3 dir = orient(normalize(float3(screen + offset / pose.z, -5.)), light.xyz);
                float d = 3.45;
                float3 p;
                float2 hit;
                for (int i = 0; i < 72; ++i) {
                    p = eye + d * dir;
                    hit = mark(p);
                    if (hit.x < .0004 || d > 6.6) break;
                    d += hit.x;
                }
                if (hit.x < .0004) {
                    sum += saturate(metalLight(p, dir, hit.y, t));
                } else {
                    sum += col;
                }
            }
            col = mix(col, .25 * sum, light.w);
        }
    }
    float grain = fract(52.982 * fract(dot(xy, float2(.06711, .005838))));
    col += (grain - .5) * .011;
    out.write(float4(col * stage.w, 1.), pixel);
}
