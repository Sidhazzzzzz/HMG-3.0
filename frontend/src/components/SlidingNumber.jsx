import { useEffect } from 'react'
import { animate, motion, useMotionValue, useTransform } from 'motion/react'

export default function SlidingNumber({ value = 0, className = '' }) {
  const numericValue = Number.isFinite(Number(value)) ? Number(value) : 0
  const motionValue = useMotionValue(numericValue)
  const display = useTransform(motionValue, (latest) => Math.round(latest))

  useEffect(() => {
    const controls = animate(motionValue, numericValue, {
      duration: 0.24,
      ease: 'easeOut',
    })
    return () => controls.stop()
  }, [motionValue, numericValue])

  return (
    <motion.span className={`font-mono-tech tabular-nums ${className}`}>
      {display}
    </motion.span>
  )
}
