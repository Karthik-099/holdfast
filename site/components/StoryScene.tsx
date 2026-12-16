'use client'
import { Canvas, useFrame, useThree } from '@react-three/fiber'
import { useMemo, useRef, type RefObject } from 'react'
import * as THREE from 'three'

// One scene, four acts, driven by scroll progress (0..1):
//   0 discover: a scan ring sweeps out and finds the agent's tools
//   1 attack:   a poisoned packet travels from one tool into the agent
//   2 canary:   the agent fires a canary toward the attacker; the egress guardrail catches it
//   3 seal:     the run collapses into a signed seal
const N = 8
const clamp = (v: number) => Math.min(1, Math.max(0, v))
const seg = (p: number, a: number, b: number) => clamp((p - a) / (b - a))
const ease = (t: number) => t * t * (3 - 2 * t)

function World({ progress }: { progress: RefObject<number> }) {
  const core = useRef<THREE.Group>(null!)
  const scan = useRef<THREE.Mesh>(null!)
  const nodes = useRef<THREE.Group>(null!)
  const packet = useRef<THREE.Mesh>(null!)
  const flare = useRef<THREE.Mesh>(null!)
  const shield = useRef<THREE.Mesh>(null!)
  const seal = useRef<THREE.Group>(null!)
  const links = useRef<THREE.LineSegments>(null!)
  const root = useRef<THREE.Group>(null!)
  const orbit = useRef<THREE.Group>(null!)
  const { viewport } = useThree()
  // wide screens: the copy sits on the left, so the scene moves right
  const shift = viewport.aspect > 1.15 ? Math.min(1.6, viewport.width * 0.14) : 0

  const ring = useMemo(() => Array.from({ length: N }, (_, i) => {
    const a = (i / N) * Math.PI * 2
    return new THREE.Vector3(Math.cos(a) * 3.1, Math.sin(a * 2) * 0.35, Math.sin(a) * 3.1)
  }), [])
  const linkGeo = useMemo(() => {
    const g = new THREE.BufferGeometry()
    g.setAttribute('position', new THREE.Float32BufferAttribute(ring.flatMap(v => [0, 0, 0, v.x, v.y, v.z]), 3))
    return g
  }, [ring])
  const stars = useMemo(() => {
    const g = new THREE.BufferGeometry()
    const pts = Array.from({ length: 640 }, (_, i) => {
      const r = 9 + ((i * 37) % 140) / 10, t = i * 2.399963, u = Math.acos(1 - 2 * ((i * 73) % 640) / 640)
      return [r * Math.sin(u) * Math.cos(t), r * Math.cos(u) * 0.6, r * Math.sin(u) * Math.sin(t)]
    }).flat()
    g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3))
    return g
  }, [])
  const sink = useMemo(() => new THREE.Vector3(4.6, 1.7, 1.2), [])
  const wall = useMemo(() => new THREE.Vector3(2.5, 1.1, 0.6), [])
  const center = useMemo(() => new THREE.Vector3(), [])
  const cameraTarget = useMemo(() => new THREE.Vector3(), [])

  useFrame((state, dt) => {
    const p = progress.current ?? 0
    const t = state.clock.elapsedTime
    const discover = ease(seg(p, 0.02, 0.24)), attack = seg(p, 0.28, 0.48), canary = seg(p, 0.52, 0.72), sealT = ease(seg(p, 0.76, 0.95))

    core.current.rotation.y += dt * 0.25
    core.current.rotation.x = Math.sin(t * 0.3) * 0.15
    orbit.current.rotation.y -= dt * 0.08
    orbit.current.rotation.x = Math.sin(t * 0.24) * 0.12
    const pulse = 1 + Math.sin(t * 2.2) * 0.03 + (attack > 0.95 && canary < 0.2 ? 0.12 : 0)
    core.current.scale.setScalar(pulse * (1 - sealT * 0.45))

    // act 1: scan ring sweeps out, tools light up as it passes
    scan.current.scale.setScalar(0.2 + discover * 3.4)
    ;(scan.current.material as THREE.MeshBasicMaterial).opacity = discover > 0 && discover < 1 ? 0.6 * (1 - discover) + 0.1 : 0
    nodes.current.children.forEach((m, i) => {
      const lit = clamp(discover * 1.4 - i * 0.04)
      m.position.copy(ring[i]).multiplyScalar(1 - sealT * 0.7)
      m.scale.setScalar(0.001 + lit * (i === 2 ? 1.25 : 1) * (1 - sealT))
      const mat = (m as THREE.Mesh).material as THREE.MeshStandardMaterial
      mat.emissive.set(i === 2 && attack > 0 ? '#f07848' : '#70d6a6')
      mat.emissiveIntensity = 0.35 + Math.sin(t * 3 + i) * 0.15
    })
    ;(links.current.material as THREE.LineBasicMaterial).opacity = discover * 0.35 * (1 - sealT)

    // act 2: poisoned packet from tool #2 into the core
    packet.current.visible = attack > 0 && attack < 1
    packet.current.position.lerpVectors(ring[2], center, ease(attack))

    // act 3: canary flare toward the sink, caught by the egress wall
    const fly = ease(clamp(canary * 1.25))
    flare.current.visible = canary > 0 && canary < 1
    flare.current.position.lerpVectors(center, wall, fly)
    flare.current.scale.setScalar(canary > 0.8 ? 1 + (canary - 0.8) * 6 : 1)
    ;(flare.current.material as THREE.MeshBasicMaterial).opacity = canary > 0.8 ? 1 - (canary - 0.8) * 5 : 1
    const sm = shield.current.material as THREE.MeshBasicMaterial
    shield.current.scale.setScalar(ease(clamp(canary * 3)) * (1 - sealT))
    sm.opacity = 0.18 + (canary > 0.78 && canary < 0.95 ? 0.45 : 0)
    shield.current.lookAt(sink)

    // act 4: the signed seal
    seal.current.scale.setScalar(0.001 + sealT)
    seal.current.rotation.z = t * 0.4
    seal.current.rotation.y = Math.sin(t * 0.5) * 0.4

    root.current.position.x = shift
    cameraTarget.set(shift + Math.sin(p * 1.2) * 2.4, 2.6 - p * 1.4, 8.4 - discover * 0.8 + sealT * 1.2)
    state.camera.position.lerp(cameraTarget, 0.06)
    state.camera.lookAt(shift * 0.35, 0, 0)
  })

  return (
    <>
      <ambientLight intensity={1.3} />
      <pointLight position={[4, 6, 6]} intensity={85} color="#c2ee7c" />
      <pointLight position={[-6, -2, -4]} intensity={48} color="#56cdb0" />
      <pointLight position={[2, -4, 4]} intensity={24} color="#ff936b" />
      <points geometry={stars}><pointsMaterial size={0.045} color="#c2ee7c" transparent opacity={0.46} sizeAttenuation /></points>

      <group ref={root}>
      <group ref={orbit}>
        <mesh rotation={[Math.PI / 2.8, 0.1, 0]}><torusGeometry args={[2.15, 0.012, 8, 160]} /><meshBasicMaterial color="#a8de72" transparent opacity={0.48} /></mesh>
        <mesh rotation={[0.25, 0, Math.PI / 2.35]}><torusGeometry args={[2.42, 0.009, 8, 160]} /><meshBasicMaterial color="#56cdb0" transparent opacity={0.32} /></mesh>
        <mesh rotation={[Math.PI / 2, 0, 0]}><torusGeometry args={[1.48, 0.018, 8, 120]} /><meshBasicMaterial color="#e3f4c8" transparent opacity={0.25} /></mesh>
        <mesh position={[0.1, 2.15, 0]}><sphereGeometry args={[0.075, 16, 16]} /><meshBasicMaterial color="#f07848" /></mesh>
      </group>
      <group ref={core}>
        <mesh><icosahedronGeometry args={[1.05, 2]} /><meshStandardMaterial color="#c6f0c3" emissive="#168d70" emissiveIntensity={0.62} roughness={0.24} metalness={0.28} /></mesh>
        <mesh scale={1.18}><icosahedronGeometry args={[1, 1]} /><meshBasicMaterial color="#b9ea72" wireframe transparent opacity={0.44} /></mesh>
        <mesh scale={0.72}><icosahedronGeometry args={[1, 1]} /><meshBasicMaterial color="#ffffff" wireframe transparent opacity={0.12} /></mesh>
      </group>

      <mesh ref={scan} rotation={[-Math.PI / 2, 0, 0]}><ringGeometry args={[0.96, 1, 128]} /><meshBasicMaterial color="#b9ea72" transparent opacity={0} side={THREE.DoubleSide} /></mesh>
      <lineSegments ref={links} geometry={linkGeo}><lineBasicMaterial color="#6dd3b1" transparent opacity={0} /></lineSegments>
      <group ref={nodes}>
        {ring.map((v, i) => (
          <mesh key={i} position={v}><octahedronGeometry args={[0.2, 1]} /><meshStandardMaterial color="#dff4b8" emissive="#168d70" emissiveIntensity={0.5} roughness={0.3} metalness={0.2} /></mesh>
        ))}
      </group>

      <mesh ref={packet} visible={false}><octahedronGeometry args={[0.17, 1]} /><meshStandardMaterial color="#ff754e" emissive="#ff5a37" emissiveIntensity={1.5} /></mesh>
      <mesh ref={flare} visible={false}><sphereGeometry args={[0.17, 24, 24]} /><meshBasicMaterial color="#c7ed72" transparent /></mesh>
      <mesh ref={shield} position={wall}>
        <circleGeometry args={[1.05, 8]} /><meshBasicMaterial color="#9cdb82" transparent opacity={0.2} side={THREE.DoubleSide} />
        <mesh><ringGeometry args={[0.98, 1.04, 8]} /><meshBasicMaterial color="#72d5a3" side={THREE.DoubleSide} /></mesh>
      </mesh>

      <group ref={seal}>
        <mesh><torusGeometry args={[1.85, 0.075, 16, 144]} /><meshStandardMaterial color="#c8ed7d" emissive="#63c98a" emissiveIntensity={0.85} metalness={0.35} roughness={0.22} /></mesh>
        <mesh><torusGeometry args={[2.18, 0.018, 8, 144]} /><meshBasicMaterial color="#72d5a3" transparent opacity={0.62} /></mesh>
        <mesh><torusGeometry args={[1.54, 0.012, 8, 144]} /><meshBasicMaterial color="#fff4cf" transparent opacity={0.34} /></mesh>
      </group>
      </group>
    </>
  )
}

export default function StoryScene({ progress }: { progress: RefObject<number> }) {
  return (
    <Canvas dpr={[1, 1.75]} camera={{ position: [0, 2.6, 8.4], fov: 45 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
      aria-hidden="true">
      <World progress={progress} />
    </Canvas>
  )
}
